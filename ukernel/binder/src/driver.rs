//! The state machine. One lock over everything: the guest's Binder is a handful of
//! list operations per call, and every cost that matters is the round trip around it.
//! Guest memory is touched only with the lock released, since each access is a round
//! trip to a thread that may be going away.

use crate::alloc::{align8, Allocator, BufferSpace};
use crate::lease::Leases;
use crate::objects::{self, Step};
use crate::smwatch::{self, ManagerEvent};
use crate::uapi::*;
use crate::{Caller, GuestFile, Opener, PollLevel, Sleep, Waker};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const EPERM: i64 = 1;
const ESRCH: i64 = 3;
const EINTR: i64 = 4;
const EBADF: i64 = 9;
const EAGAIN: i64 = 11;
const EFAULT: i64 = 14;
const EBUSY: i64 = 16;
const EINVAL: i64 = 22;
const ENOSPC: i64 = 28;
const EPROTO: i64 = 71;

const PROT_WRITE: i32 = 2;
const PAGE: u64 = 4096;

/// What a process may map; a larger mapping is not refused, only cut.
pub const MAX_AREA: usize = 4 * 1024 * 1024;
/// A read needs room for this much before work is taken off a list.
const MIN_READ: u64 = 4 + SIZE_TXN as u64;
/// Bytes of a `BC_*` buffer taken at once.
const MAX_COMMANDS: usize = 256 * 1024;

const LOOPER_REGISTERED: u32 = 1;
const LOOPER_ENTERED: u32 = 2;
const LOOPER_EXITED: u32 = 4;
const LOOPER_INVALID: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcId(u32);

type NodeId = u32;
type TxnId = u32;

/// What a read can find on a list.
#[derive(Debug)]
enum Work {
    Txn(TxnId),
    Complete { spam: bool },
    Error(u32),
    /// A node whose counts differ from what its owner has been told.
    Node(NodeId),
    Dead(u64),
    ClearDone(u64),
}

struct Thread {
    looper: u32,
    todo: VecDeque<Work>,
    /// Something on `todo` is worth waking for. A completion on its own is not: it
    /// waits to go out with the reply.
    kick: bool,
    /// Return from a read at once. A new thread has this until its first call ends.
    need_return: bool,
    stack: Option<TxnId>,
    /// A failure is queued; commands after the one that failed are not taken.
    error_queued: bool,
    ext: ExtError,
    in_ioctl: bool,
    asleep: Option<Arc<dyn Waker>>,
    /// The read buffer last found writable, which saves the probe on every read.
    read_ok: u64,
}

#[derive(Clone, Copy)]
struct ExtError {
    id: u32,
    command: u32,
    param: i32,
}

const NO_ERROR: ExtError = ExtError { id: 0, command: BR_OK, param: 0 };

struct Node {
    owner: Option<u32>,
    ptr: u64,
    cookie: u64,
    flags: u32,
    /// References from handles: how many there are, how many of them strong.
    refs: u32,
    strong_refs: u32,
    local_strong: u32,
    local_weak: u32,
    /// What the owner has been told, and which of that it has yet to acknowledge.
    told_strong: bool,
    told_weak: bool,
    pending_strong: bool,
    pending_weak: bool,
    queued: bool,
    /// One oneway at a time per node: the rest wait here for a `BC_FREE_BUFFER`.
    async_busy: bool,
    async_todo: VecDeque<TxnId>,
    holders: Vec<u32>,
}

impl Node {
    fn wants_strong(&self) -> bool {
        self.strong_refs > 0 || self.local_strong > 0
    }
    fn wants_weak(&self) -> bool {
        self.refs > 0 || self.local_weak > 0 || self.wants_strong()
    }
    /// A oneway buffer of this node's is out, or more wait for it.
    fn async_pending(&self) -> bool {
        self.async_busy || !self.async_todo.is_empty()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DeathPhase {
    Armed,
    Queued,
    Delivered,
}

struct Death {
    cookie: u64,
    phase: DeathPhase,
}

struct Ref {
    node: NodeId,
    strong: u32,
    weak: u32,
    death: Option<Death>,
}

/// What a buffer holds on the proc's behalf, undone when it is freed.
#[derive(Clone, Copy)]
enum Held {
    Local { node: NodeId, strong: bool },
    Handle { desc: u32, strong: bool },
}

struct Buf {
    size: usize,
    oneway: bool,
    node: Option<NodeId>,
    txn: Option<TxnId>,
    clear: bool,
    sender_pid: i32,
    held: Vec<Held>,
    /// Fds that came in an fd array: freeing the buffer closes them, the `sg` transcript
    /// shows. A plain fd object is the receiver's to close.
    close: Vec<i32>,
}

struct Area {
    space: Box<dyn BufferSpace>,
    alloc: Allocator,
    bufs: Leases<Buf>,
    spam_detected: bool,
}

struct Proc {
    device: usize,
    pid: i32,
    opener: Arc<dyn Opener>,
    secctx: Vec<u8>,
    threads: HashMap<i32, Thread>,
    todo: VecDeque<Work>,
    /// Threads asleep for process work, latest last.
    waiting: Vec<i32>,
    nodes: BTreeMap<u64, NodeId>,
    refs: BTreeMap<u32, Ref>,
    by_node: HashMap<NodeId, u32>,
    area: Option<Area>,
    max_threads: u32,
    requested: u32,
    started: u32,
    spam_detection: bool,
    /// Cookies of `BR_DEAD_BINDER`s awaiting `BC_DEAD_BINDER_DONE`, each with whether
    /// the notification was cleared in the meantime.
    delivered: Vec<(u64, bool)>,
    level: Option<Arc<dyn PollLevel>>,
    /// `BINDER_FREEZE`: calls are refused with `BR_FROZEN_REPLY`, oneways still queue.
    frozen: bool,
    /// A call, or a oneway, came while frozen. Each `BINDER_FREEZE` clears both.
    sync_recv: bool,
    async_recv: bool,
}

/// A file on its way to the receiver. Its fd exists once the receiver reads the
/// transaction, and goes in the buffer at `at`.
struct Pending {
    at: usize,
    file: GuestFile,
    array: bool,
}

struct Txn {
    from: Option<(u32, i32)>,
    from_parent: Option<TxnId>,
    to_proc: u32,
    to_thread: Option<i32>,
    to_parent: Option<TxnId>,
    node: Option<NodeId>,
    code: u32,
    flags: u32,
    sender_pid: i32,
    sender_euid: u32,
    /// None once the receiver has freed it or it went with its process.
    buffer: Option<usize>,
    data_size: u64,
    offsets_size: u64,
    secctx: Option<u64>,
    files: Vec<Pending>,
    sm: Option<(u32, String)>,
}

impl Txn {
    fn oneway(&self) -> bool {
        self.flags & TF_ONE_WAY != 0
    }
}

struct Device {
    manager: Option<NodeId>,
    manager_uid: Option<u32>,
}

struct State {
    watch_manager: bool,
    manager_events: VecDeque<ManagerEvent>,
    devices: Vec<Device>,
    procs: HashMap<u32, Proc>,
    nodes: HashMap<NodeId, Node>,
    txns: HashMap<TxnId, Txn>,
    next_proc: u32,
    next_node: NodeId,
    next_txn: TxnId,
    next_error: u32,
}

pub struct Driver {
    state: Mutex<State>,
}

/// What an ioctl comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ioctl {
    pub ret: i64,
    /// No work is left for a poller, so the level can come down.
    pub lower: bool,
}

/// Why a transaction did not happen.
#[derive(Clone, Copy, Debug)]
struct Fail {
    br: u32,
    errno: i64,
}

const fn failed(errno: i64) -> Fail {
    Fail { br: BR_FAILED_REPLY, errno }
}

const fn dead(errno: i64) -> Fail {
    Fail { br: BR_DEAD_REPLY, errno }
}

/// What a step needs from the sender, fetched with the lock released.
enum Load {
    Nothing,
    File(Result<GuestFile, i64>),
    Bytes(Result<Vec<u8>, i64>),
    Files(Result<Vec<Result<GuestFile, i64>>, i64>),
}

/// One `BC_TRANSACTION` or `BC_REPLY`, with what it names already read from the guest.
struct Request {
    tr: TxnData,
    data: Result<Vec<u8>, i64>,
    offsets: Result<Vec<u8>, i64>,
    extra: u64,
    reply: bool,
    steps: Vec<Step>,
    loads: Vec<Load>,
}

/// How taking work off the lists ended.
enum Drained {
    /// A transaction or a death went out, or room ran short.
    Stopped,
    /// The lists ran out, perhaps with nothing said, as when a node needs no news.
    Empty,
    /// This transaction is next, and first its files need fds in the receiver.
    Files(TxnId, Vec<Pending>),
}

impl Driver {
    pub fn new() -> Arc<Driver> {
        Arc::new(Driver {
            state: Mutex::new(State {
                watch_manager: false,
                manager_events: VecDeque::new(),
                devices: Vec::new(),
                procs: HashMap::new(),
                nodes: HashMap::new(),
                txns: HashMap::new(),
                next_proc: 1,
                next_node: 1,
                next_txn: 1,
                next_error: 1,
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("binder")
    }

    /// The lock again, for a call of process `p` that let go of it to touch guest
    /// memory (CR M4-02-1). Its file may have had its last close in between, which
    /// `release` turns into the end of the process: the service ends a file when its
    /// host fds do, and a SIGKILLed process closes them all at once, threads in calls
    /// or not. A kernel's ioctl holds the file, so its binder_release waits; nothing
    /// holds it here, so the call ends as one made after the close would: -EBADF, with
    /// nothing done.
    fn live(&self, p: u32) -> Result<MutexGuard<'_, State>, i64> {
        let st = self.lock();
        if st.procs.contains_key(&p) {
            Ok(st)
        } else {
            Err(-EBADF)
        }
    }

    /// Observe synchronous IServiceManager calls on handle 0. Off by default.
    pub fn watch_manager(&self, on: bool) {
        self.lock().watch_manager = on;
    }

    /// Drain completed calls, retaining at most the latest 4096 until drained.
    pub fn take_manager_events(&self) -> Vec<ManagerEvent> {
        self.lock().manager_events.drain(..).collect()
    }

    /// A device of its own: its own context manager, its own handle 0.
    pub fn add_device(&self) -> usize {
        let mut st = self.lock();
        st.devices.push(Device { manager: None, manager_uid: None });
        st.devices.len() - 1
    }

    /// `secctx` is the opener's security context, for receivers that ask for it.
    pub fn open(&self, device: usize, caller: &dyn Caller, opener: Arc<dyn Opener>, secctx: &[u8]) -> ProcId {
        let mut st = self.lock();
        let id = st.next_proc;
        st.next_proc += 1;
        let mut secctx = secctx.to_vec();
        secctx.push(0);
        st.procs.insert(
            id,
            Proc {
                device,
                pid: caller.pid(),
                opener,
                secctx,
                threads: HashMap::new(),
                todo: VecDeque::new(),
                waiting: Vec::new(),
                nodes: BTreeMap::new(),
                refs: BTreeMap::new(),
                by_node: HashMap::new(),
                area: None,
                max_threads: 0,
                requested: 0,
                started: 0,
                spam_detection: false,
                delivered: Vec::new(),
                level: None,
                frozen: false,
                sync_recv: false,
                async_recv: false,
            },
        );
        ProcId(id)
    }

    pub fn set_level(&self, proc: ProcId, level: Arc<dyn PollLevel>) {
        if let Some(p) = self.lock().procs.get_mut(&proc.0) {
            p.level = Some(level);
        }
    }

    /// May this mapping happen, and how large is it? `map_area` then gives it memory.
    pub fn check_mmap(&self, proc: ProcId, caller: &dyn Caller, len: u64, prot: i32) -> Result<usize, i64> {
        let st = self.lock();
        let p = st.procs.get(&proc.0).ok_or(-EBADF)?;
        if p.pid != caller.pid() {
            return Err(-EINVAL);
        }
        if prot & PROT_WRITE != 0 {
            return Err(-EPERM);
        }
        if p.area.is_some() {
            return Err(-EBUSY);
        }
        // The kernel sees whole pages, whatever length the guest asked for.
        Ok((len.saturating_add(PAGE - 1) & !(PAGE - 1)).min(MAX_AREA as u64) as usize)
    }

    pub fn map_area(&self, proc: ProcId, space: Box<dyn BufferSpace>, size: usize) {
        if let Some(p) = self.lock().procs.get_mut(&proc.0) {
            p.area = Some(Area { space, alloc: Allocator::new(size), bufs: Leases::new(), spam_detected: false });
        }
    }

    /// The guest has the area mapped at `base`.
    pub fn area_mapped(&self, proc: ProcId, base: u64) {
        if let Some(area) = self.lock().procs.get_mut(&proc.0).and_then(|p| p.area.as_mut()) {
            area.bufs.set_base(base);
        }
    }

    /// After the caller took the poll level down because an ioctl left nothing to poll
    /// for (`Ioctl::lower`): work queued since that ioctl let go of the lock found the
    /// level still up, so its raise did nothing, and the lower would hide it. Raise it
    /// again if there is work now. A poller (servicemanager's Looper) otherwise never
    /// wakes, and every caller waits on it (M3-04).
    pub fn relevel(&self, proc: ProcId) {
        let st = self.lock();
        if let Some(p) = st.procs.get(&proc.0) {
            if p.pollable() {
                if let Some(level) = &p.level {
                    level.raise();
                }
            }
        }
    }

    pub fn release(&self, proc: ProcId) {
        self.lock().release_proc(proc.0);
    }

    pub fn ioctl(&self, proc: ProcId, c: &dyn Caller, cmd: u32, arg: u64, nonblock: bool) -> Ioctl {
        let tid = c.tid();
        {
            let mut st = self.lock();
            let Some(p) = st.procs.get_mut(&proc.0) else { return Ioctl { ret: -EBADF, lower: false } };
            p.thread(tid).in_ioctl = true;
        }
        let ret = match cmd {
            BINDER_WRITE_READ => self.write_read(proc.0, c, arg, nonblock),
            BINDER_SET_MAX_THREADS => self.set_max_threads(proc.0, c, arg),
            BINDER_SET_CONTEXT_MGR => self.set_manager(proc.0, c.euid(), 0, 0, 0),
            BINDER_SET_CONTEXT_MGR_EXT => self.set_manager_ext(proc.0, c, arg),
            BINDER_THREAD_EXIT => match self.live(proc.0) {
                Ok(mut st) => {
                    st.release_thread(proc.0, tid);
                    0
                }
                Err(e) => e,
            },
            BINDER_VERSION => put(c, arg, &CURRENT_PROTOCOL_VERSION.to_le_bytes()),
            BINDER_GET_NODE_DEBUG_INFO => self.node_debug_info(proc.0, c, arg),
            BINDER_GET_NODE_INFO_FOR_REF => self.node_info_for_ref(proc.0, c, arg),
            BINDER_ENABLE_ONEWAY_SPAM_DETECTION => self.enable_spam(proc.0, c, arg),
            BINDER_GET_EXTENDED_ERROR => self.extended_error(proc.0, c, arg),
            BINDER_FREEZE => self.freeze(proc.0, c, arg),
            BINDER_GET_FROZEN_INFO => self.frozen_info(proc.0, c, arg),
            _ => -EINVAL,
        };
        let mut st = self.lock();
        let Some(p) = st.procs.get_mut(&proc.0) else { return Ioctl { ret, lower: false } };
        if let Some(t) = p.threads.get_mut(&tid) {
            t.in_ioctl = false;
            t.need_return = false;
        }
        Ioctl { ret, lower: !p.pollable() }
    }

    fn set_max_threads(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let mut word = [0u8; 4];
        if let Err(e) = c.read_mem(arg, &mut word) {
            return e;
        }
        if let Some(proc) = self.lock().procs.get_mut(&p) {
            proc.max_threads = u32::from_le_bytes(word);
        }
        0
    }

    fn enable_spam(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let mut word = [0u8; 4];
        if let Err(e) = c.read_mem(arg, &mut word) {
            return e;
        }
        if let Some(proc) = self.lock().procs.get_mut(&p) {
            proc.spam_detection = u32::from_le_bytes(word) != 0;
        }
        0
    }

    fn set_manager_ext(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let mut flat = [0u8; SIZE_FLAT];
        if let Err(e) = c.read_mem(arg, &mut flat) {
            return e;
        }
        self.set_manager(p, c.euid(), u32_at(&flat, 4), u64_at(&flat, 8), u64_at(&flat, 16))
    }

    fn set_manager(&self, p: u32, euid: u32, flags: u32, ptr: u64, cookie: u64) -> i64 {
        let mut st = match self.live(p) {
            Ok(st) => st,
            Err(e) => return e,
        };
        let device = st.procs[&p].device;
        if st.devices[device].manager.is_some() {
            return -EBUSY;
        }
        if st.devices[device].manager_uid.is_some_and(|uid| uid != euid) {
            return -EPERM;
        }
        let node = st.new_node(p, ptr, cookie, flags);
        let n = st.nodes.get_mut(&node).expect("new node");
        // The manager was never told about this node, and will not be.
        n.local_strong = 1;
        n.local_weak = 1;
        n.told_strong = true;
        n.told_weak = true;
        st.devices[device].manager = Some(node);
        st.devices[device].manager_uid = Some(euid);
        0
    }

    /// `BINDER_FREEZE`, as the `freeze` transcript has it. The target is every process
    /// the pid has open on the caller's device, `-EINVAL` if none. Freezing marks them
    /// first, so no new call gets in, then waits up to `timeout_ms` for the calls they
    /// owe to end; with some left over they are thawed again and it is `-EAGAIN`, at
    /// once when the timeout is 0. Thawing always succeeds. Either way clears what the
    /// targets were sent while frozen.
    fn freeze(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let mut raw = [0u8; SIZE_FREEZE_INFO];
        if let Err(e) = c.read_mem(arg, &mut raw) {
            return e;
        }
        let (pid, enable, timeout) = (u32_at(&raw, 0) as i32, u32_at(&raw, 4) != 0, u32_at(&raw, 8));
        let targets = {
            let mut st = match self.live(p) {
                Ok(st) => st,
                Err(e) => return e,
            };
            let targets = st.procs_of(p, pid);
            if targets.is_empty() {
                return -EINVAL;
            }
            for &t in &targets {
                let q = st.proc(t);
                q.frozen = enable;
                q.sync_recv = false;
                q.async_recv = false;
            }
            if !enable || !targets.iter().any(|&t| st.outstanding(t)) {
                return 0;
            }
            targets
        };
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout));
        loop {
            let waiting = Instant::now() < deadline;
            if waiting {
                std::thread::sleep(Duration::from_millis(2));
            }
            let mut st = self.lock();
            let live: Vec<u32> = targets.iter().copied().filter(|t| st.procs.contains_key(t)).collect();
            if !live.iter().any(|&t| st.outstanding(t)) {
                return 0;
            }
            if !waiting {
                for t in live {
                    st.proc(t).frozen = false;
                }
                return -EAGAIN;
            }
        }
    }

    /// `BINDER_GET_FROZEN_INFO`: `sync_recv` bit 0 a call came while frozen, bit 1 calls
    /// to it are still unfinished, frozen or not; `async_recv` a oneway came while frozen.
    fn frozen_info(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let mut raw = [0u8; SIZE_FROZEN_STATUS];
        if let Err(e) = c.read_mem(arg, &mut raw) {
            return e;
        }
        let (sync, oneway) = {
            let st = match self.live(p) {
                Ok(st) => st,
                Err(e) => return e,
            };
            let targets = st.procs_of(p, u32_at(&raw, 0) as i32);
            if targets.is_empty() {
                return -EINVAL;
            }
            let (mut sync, mut oneway) = (0u32, 0u32);
            for t in targets {
                let q = &st.procs[&t];
                sync |= u32::from(q.sync_recv) | u32::from(st.outstanding(t)) << 1;
                oneway |= u32::from(q.async_recv);
            }
            (sync, oneway)
        };
        raw[4..8].copy_from_slice(&sync.to_le_bytes());
        raw[8..12].copy_from_slice(&oneway.to_le_bytes());
        put(c, arg, &raw)
    }

    fn extended_error(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let e = {
            let mut st = match self.live(p) {
                Ok(st) => st,
                Err(e) => return e,
            };
            let t = st.procs.get_mut(&p).expect("live").thread(c.tid());
            std::mem::replace(&mut t.ext, NO_ERROR)
        };
        let mut b = [0u8; 12];
        b[0..4].copy_from_slice(&e.id.to_le_bytes());
        b[4..8].copy_from_slice(&e.command.to_le_bytes());
        b[8..12].copy_from_slice(&e.param.to_le_bytes());
        put(c, arg, &b)
    }

    fn node_debug_info(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let mut b = [0u8; 24];
        if let Err(e) = c.read_mem(arg, &mut b) {
            return e;
        }
        let after = u64_at(&b, 0);
        let mut out = [0u8; 24];
        {
            let st = match self.live(p) {
                Ok(st) => st,
                Err(e) => return e,
            };
            let proc = &st.procs[&p];
            let next = proc.nodes.range(after.saturating_add(1)..).next();
            if let Some((_, id)) = next {
                let n = &st.nodes[id];
                out[0..8].copy_from_slice(&n.ptr.to_le_bytes());
                out[8..16].copy_from_slice(&n.cookie.to_le_bytes());
                out[16..20].copy_from_slice(&u32::from(n.told_strong).to_le_bytes());
                out[20..24].copy_from_slice(&u32::from(n.told_weak).to_le_bytes());
            }
        }
        put(c, arg, &out)
    }

    fn node_info_for_ref(&self, p: u32, c: &dyn Caller, arg: u64) -> i64 {
        let mut b = [0u8; 24];
        if let Err(e) = c.read_mem(arg, &mut b) {
            return e;
        }
        if b[4..].iter().any(|&v| v != 0) {
            return -EINVAL;
        }
        let desc = u32_at(&b, 0);
        let (strong, weak) = {
            let st = match self.live(p) {
                Ok(st) => st,
                Err(e) => return e,
            };
            let proc = &st.procs[&p];
            let manager = st.devices[proc.device].manager;
            if manager.is_none_or(|n| st.nodes[&n].owner != Some(p)) {
                return -EPERM;
            }
            let Some(r) = proc.refs.get(&desc) else { return -EINVAL };
            let n = &st.nodes[&r.node];
            (n.strong_refs + n.local_strong, n.refs - n.strong_refs + n.local_weak)
        };
        b[4..8].copy_from_slice(&strong.to_le_bytes());
        b[8..12].copy_from_slice(&weak.to_le_bytes());
        put(c, arg, &b)
    }

    fn write_read(&self, p: u32, c: &dyn Caller, arg: u64, nonblock: bool) -> i64 {
        let mut bwr = [0u8; SIZE_BWR];
        if let Err(e) = c.read_mem(arg, &mut bwr) {
            return e;
        }
        let (write_size, read_size) = (u64_at(&bwr, 0), u64_at(&bwr, 24));
        let (write_buffer, read_buffer) = (u64_at(&bwr, 16), u64_at(&bwr, 40));
        let (mut write_consumed, mut read_consumed) = (u64_at(&bwr, 8), u64_at(&bwr, 32));
        let mut ret = 0;
        // What the read side stores, in order, before the updated struct goes back.
        let mut stores = Vec::new();
        let mut read_got = 0;
        if write_size > 0 {
            ret = self.thread_write(p, c, write_buffer, write_size, &mut write_consumed);
        }
        if ret < 0 {
            read_consumed = 0;
        } else if read_size > 0 {
            match self.thread_read(p, c, read_buffer, read_size, read_consumed, nonblock) {
                Ok((pending, got)) => (stores, read_got) = (pending, got),
                Err(e) => ret = e,
            }
            let mut st = self.lock();
            if let Some(proc) = st.procs.get_mut(&p) {
                if !proc.todo.is_empty() {
                    proc.wake_one();
                }
            }
        }
        // One store for all of it (M3-16). A read-side store that fails is a read
        // that returns its fault with nothing more consumed, and the struct still
        // goes back: what storing each in turn did.
        bwr[8..16].copy_from_slice(&write_consumed.to_le_bytes());
        bwr[32..40].copy_from_slice(&(read_consumed + read_got).to_le_bytes());
        let ranges: Vec<(u64, &[u8])> = stores
            .iter()
            .map(|(addr, bytes)| (*addr, bytes.as_slice()))
            .chain([(arg, &bwr[..])])
            .collect();
        match c.write_mems(&ranges) {
            Ok(()) => ret,
            Err((i, e)) if i + 1 == ranges.len() => {
                if ret < 0 {
                    ret
                } else {
                    e
                }
            }
            Err((_, e)) => {
                bwr[32..40].copy_from_slice(&read_consumed.to_le_bytes());
                let _ = put(c, arg, &bwr);
                e
            }
        }
    }

    fn thread_write(&self, p: u32, c: &dyn Caller, buffer: u64, size: u64, consumed: &mut u64) -> i64 {
        while *consumed < size {
            let mut cmds = vec![0u8; (size - *consumed).min(MAX_COMMANDS as u64) as usize];
            let got = c.read_mem_short(buffer.wrapping_add(*consumed), &mut cmds);
            cmds.truncate(got);
            let mut at = 0usize;
            while at < cmds.len() {
                let stopped = self.lock().procs.get_mut(&p).is_none_or(|proc| proc.thread(c.tid()).error_queued);
                if stopped {
                    return 0;
                }
                let start = at;
                match self.command(p, c, &cmds, &mut at) {
                    Ok(()) => *consumed += (at - start) as u64,
                    // Cut off by the end of this batch: the next one starts with it.
                    Err(e) if e == -EFAULT && start > 0 => break,
                    Err(e) => return e,
                }
            }
            if cmds.is_empty() {
                return -EFAULT;
            }
        }
        0
    }

    /// One command at `*at`. `Err(-EFAULT)` also means the command is cut off.
    fn command(&self, p: u32, c: &dyn Caller, cmds: &[u8], at: &mut usize) -> Result<(), i64> {
        let tid = c.tid();
        let take = |at: &mut usize, n: usize| -> Result<&[u8], i64> {
            let piece = cmds.get(*at..*at + n).ok_or(-EFAULT)?;
            *at += n;
            Ok(piece)
        };
        let cmd = u32_at(take(at, 4)?, 0);
        match cmd {
            BC_TRANSACTION | BC_REPLY => {
                let tr = TxnData::decode(take(at, SIZE_TXN)?);
                self.transact(p, c, tr, 0, cmd == BC_REPLY)?;
            }
            BC_TRANSACTION_SG | BC_REPLY_SG => {
                let body = take(at, SIZE_TXN_SG)?;
                let tr = TxnData::decode(body);
                self.transact(p, c, tr, u64_at(body, SIZE_TXN), cmd == BC_REPLY_SG)?;
            }
            BC_FREE_BUFFER => {
                let addr = u64_at(take(at, 8)?, 0);
                let close = self.live(p)?.free_buffer(p, addr);
                for fd in close {
                    c.close_fd(fd);
                }
            }
            BC_INCREFS | BC_ACQUIRE | BC_RELEASE | BC_DECREFS => {
                let desc = u32_at(take(at, 4)?, 0);
                let up = cmd == BC_INCREFS || cmd == BC_ACQUIRE;
                let strong = cmd == BC_ACQUIRE || cmd == BC_RELEASE;
                self.live(p)?.change_handle(p, desc, up, strong);
            }
            BC_INCREFS_DONE | BC_ACQUIRE_DONE => {
                let body = take(at, 16)?;
                self.live(p)?.node_done(p, u64_at(body, 0), u64_at(body, 8), cmd == BC_ACQUIRE_DONE);
            }
            BC_REGISTER_LOOPER => {
                let mut st = self.live(p)?;
                let proc = st.procs.get_mut(&p).expect("live");
                let requested = proc.requested;
                let entered = proc.thread(tid).looper & LOOPER_ENTERED != 0;
                if entered || requested == 0 {
                    proc.thread(tid).looper |= LOOPER_INVALID;
                } else {
                    proc.requested -= 1;
                    proc.started += 1;
                }
                proc.thread(tid).looper |= LOOPER_REGISTERED;
            }
            BC_ENTER_LOOPER => {
                let mut st = self.live(p)?;
                let t = st.procs.get_mut(&p).expect("live").thread(tid);
                if t.looper & LOOPER_REGISTERED != 0 {
                    t.looper |= LOOPER_INVALID;
                }
                t.looper |= LOOPER_ENTERED;
            }
            BC_EXIT_LOOPER => {
                let mut st = self.live(p)?;
                st.procs.get_mut(&p).expect("live").thread(tid).looper |= LOOPER_EXITED;
            }
            BC_REQUEST_DEATH_NOTIFICATION | BC_CLEAR_DEATH_NOTIFICATION => {
                let body = take(at, 12)?;
                let (desc, cookie) = (u32_at(body, 0), u64_at(body, 4));
                let mut st = self.live(p)?;
                if cmd == BC_REQUEST_DEATH_NOTIFICATION {
                    st.request_death(p, tid, desc, cookie);
                } else {
                    st.clear_death(p, tid, desc, cookie);
                }
            }
            BC_DEAD_BINDER_DONE => {
                let cookie = u64_at(take(at, 8)?, 0);
                self.live(p)?.dead_done(p, tid, cookie);
            }
            _ => return Err(-EINVAL),
        }
        Ok(())
    }

    /// What the sender's memory holds is read with the lock released; the sender may be
    /// gone when it is taken again (`live`). What was taken from it, its files among
    /// them, then goes with the request.
    fn transact(&self, p: u32, c: &dyn Caller, tr: TxnData, extra: u64, reply: bool) -> Result<(), i64> {
        // A size past any area fails at allocation, and must not reach this copy.
        let fetch = |addr: u64, len: u64| -> Result<Vec<u8>, i64> {
            if len > MAX_AREA as u64 {
                return Err(-ENOSPC);
            }
            let mut out = vec![0u8; len as usize];
            c.read_mem(addr, &mut out)?;
            Ok(out)
        };
        // Both in one trip where the caller can (M3-16); one by one if that fails, which
        // tells the two faults apart.
        let both = tr.data_size <= MAX_AREA as u64 && tr.offsets_size <= MAX_AREA as u64;
        let (mut data, mut offsets) = (Vec::new(), Vec::new());
        if both {
            data.resize(tr.data_size as usize, 0);
            offsets.resize(tr.offsets_size as usize, 0);
        }
        let (data, offsets) = if both
            && c.read_mems(&mut [(tr.buffer, &mut data[..]), (tr.offsets, &mut offsets[..])]).is_ok()
        {
            (Ok(data), Ok(offsets))
        } else {
            (fetch(tr.buffer, tr.data_size), fetch(tr.offsets, tr.offsets_size))
        };
        let steps = match (&data, &offsets) {
            (Ok(data), Ok(offsets)) => objects::plan(data, offsets, extra),
            _ => Vec::new(),
        };
        // Whatever the steps come to under the lock, this is the only look at the
        // sender's memory they get. A source that faults is EINVAL, not EFAULT: `sg`.
        let loads = steps
            .iter()
            .map(|step| match *step {
                Step::Fd { fd, .. } => Load::File(c.take_fd(fd)),
                Step::Buffer { src, len, .. } => Load::Bytes(fetch(src, len).map_err(|_| -EINVAL)),
                Step::FdArray { src, count, .. } => Load::Files(fetch(src, count * 4).map_err(|_| -EINVAL).map(|fds| {
                    fds.chunks_exact(4).map(|fd| c.take_fd(u32_at(fd, 0) as i32)).collect()
                })),
                _ => Load::Nothing,
            })
            .collect();
        let request = Request { tr, data, offsets, extra, reply, steps, loads };
        self.live(p)?.transaction(p, c.tid(), request);
        Ok(())
    }

    /// Give the guest fds for `files`, stopping at the first it has no room for.
    fn install(&self, c: &dyn Caller, files: &[Pending]) -> Option<Vec<i32>> {
        let mut fds = Vec::with_capacity(files.len());
        for pending in files {
            match c.install_fd(&pending.file) {
                Ok(fd) => fds.push(fd),
                Err(_) => {
                    for &fd in &fds {
                        c.close_fd(fd);
                    }
                    return None;
                }
            }
        }
        Some(fds)
    }

    /// What the guest is to read: the stores to make, in order, and how much more of
    /// the buffer they consume. `write_read` makes them, together with its own.
    fn thread_read(
        &self,
        p: u32,
        c: &dyn Caller,
        buffer: u64,
        size: u64,
        consumed: u64,
        nonblock: bool,
    ) -> Result<(Vec<(u64, Vec<u8>)>, u64), i64> {
        let tid = c.tid();
        let mut out = Vec::with_capacity(256);
        // Wraps for a read_size under the leading word, and the guest then gets a whole
        // command past its buffer: what the `err` transcript shows a kernel doing.
        let end = size.wrapping_sub(consumed);
        if consumed == 0 {
            // The kernel stores this word before it looks at anything. The stored
            // bytes go out in one piece below, so a bad buffer has to be caught here,
            // while the work is still on its list.
            let known = {
                let mut st = self.lock();
                st.procs.get_mut(&p).is_some_and(|proc| proc.thread(tid).read_ok == buffer)
            };
            if !known {
                c.write_mem(buffer, &BR_NOOP.to_le_bytes())?;
                if let Some(proc) = self.lock().procs.get_mut(&p) {
                    proc.thread(tid).read_ok = buffer;
                }
            }
            out.extend_from_slice(&BR_NOOP.to_le_bytes());
        }
        let waker = c.waker();
        let mut interrupted = false;
        let mut st = self.lock();
        loop {
            let Some(proc) = st.procs.get_mut(&p) else { break };
            let t = proc.thread(tid);
            // A thread that never joined the pool only hears what is addressed to it.
            let looping = t.looper & (LOOPER_REGISTERED | LOOPER_ENTERED) != 0;
            let for_proc = looping && t.stack.is_none() && t.todo.is_empty();
            let need_return = t.need_return;
            let work = t.kick || need_return || (for_proc && !proc.todo.is_empty());
            if !work {
                // Nothing counts as read, not even the leading BR_NOOP.
                if interrupted {
                    return Err(-EINTR);
                }
                if nonblock {
                    return Err(-EAGAIN);
                }
                let t = proc.thread(tid);
                t.asleep = Some(waker.clone());
                if for_proc {
                    proc.waiting.push(tid);
                }
                drop(st);
                interrupted = c.sleep() == Sleep::Interrupted;
                st = self.lock();
                if let Some(proc) = st.procs.get_mut(&p) {
                    proc.thread(tid).asleep = None;
                    proc.waiting.retain(|&w| w != tid);
                }
                continue;
            }
            match st.drain(p, tid, for_proc, &mut out, end) {
                Drained::Stopped => break,
                Drained::Empty => {}
                Drained::Files(id, files) => {
                    drop(st);
                    let fds = self.install(c, &files);
                    st = self.lock();
                    let delivered = st.arrive(p, tid, id, &files, fds.as_deref(), &mut out);
                    if delivered {
                        break;
                    }
                    if let Some(fds) = fds {
                        // Its process closed the device while the fds were on the way.
                        drop(st);
                        for fd in fds {
                            c.close_fd(fd);
                        }
                        st = self.lock();
                    }
                }
            }
            if consumed + out.len() as u64 == 4 && !need_return {
                continue;
            }
            break;
        }
        if let Some(t) = st.procs.get_mut(&p).and_then(|proc| proc.threads.get_mut(&tid)) {
            t.kick &= !t.todo.is_empty();
        }
        let spawn = st.procs.get_mut(&p).is_some_and(|proc| {
            let eligible = proc.requested == 0
                && proc.waiting.is_empty()
                && proc.started < proc.max_threads
                && proc.thread(tid).looper & (LOOPER_REGISTERED | LOOPER_ENTERED) != 0;
            if eligible {
                proc.requested += 1;
            }
            eligible
        });
        drop(st);
        let mut stores = Vec::with_capacity(2);
        if spawn {
            if consumed == 0 {
                out[0..4].copy_from_slice(&BR_SPAWN_LOOPER.to_le_bytes());
            } else {
                stores.push((buffer, BR_SPAWN_LOOPER.to_le_bytes().to_vec()));
            }
        }
        // `out` is what the guest reads. The buffer was probed, so a fault storing it
        // is the guest unmapping it under its own call.
        let got = out.len() as u64;
        if !out.is_empty() {
            stores.push((buffer.wrapping_add(consumed), out));
        }
        Ok((stores, got))
    }
}

/// Rewrite a flat object at `at` as what the receiver is to see.
fn write_flat(data: &mut [u8], at: usize, ty: u32, binder: u64, cookie: u64) {
    data[at..at + 4].copy_from_slice(&ty.to_le_bytes());
    data[at + 8..at + 16].copy_from_slice(&binder.to_le_bytes());
    data[at + 16..at + 24].copy_from_slice(&cookie.to_le_bytes());
}

fn put(c: &dyn Caller, addr: u64, data: &[u8]) -> i64 {
    match c.write_mem(addr, data) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

impl Proc {
    fn thread(&mut self, tid: i32) -> &mut Thread {
        self.threads.entry(tid).or_insert_with(|| Thread {
            looper: 0,
            todo: VecDeque::new(),
            kick: false,
            need_return: true,
            stack: None,
            error_queued: false,
            ext: NO_ERROR,
            in_ioctl: false,
            asleep: None,
            read_ok: 0,
        })
    }

    /// Hand process work to a sleeper, or leave it for a poller.
    fn wake_one(&mut self) {
        if let Some(tid) = self.waiting.pop() {
            if let Some(waker) = self.threads.get(&tid).and_then(|t| t.asleep.as_ref()) {
                waker.wake();
            }
        } else if let Some(level) = &self.level {
            level.raise();
        }
    }

    fn pollable(&self) -> bool {
        !self.todo.is_empty() || self.threads.values().any(|t| t.kick && !t.in_ioctl)
    }

    fn queue(&mut self, work: Work) {
        self.todo.push_back(work);
        self.wake_one();
    }

    fn queue_thread(&mut self, tid: i32, work: Work) {
        let t = self.thread(tid);
        t.todo.push_back(work);
        t.kick = true;
        if let Some(waker) = &t.asleep {
            waker.wake();
        } else if !t.in_ioctl && t.looper & (LOOPER_ENTERED | LOOPER_REGISTERED) != 0 {
            if let Some(level) = &self.level {
                level.raise();
            }
        }
    }

    /// A thread that loops may take its notification itself; others leave it to one
    /// that does.
    fn queue_here(&mut self, tid: i32, work: Work) {
        if self.thread(tid).looper & (LOOPER_ENTERED | LOOPER_REGISTERED) != 0 {
            self.queue_thread(tid, work);
        } else {
            self.queue(work);
        }
    }

    fn new_desc(&self, manager: bool) -> u32 {
        let mut desc = u32::from(!manager);
        for &used in self.refs.keys() {
            if used == desc {
                desc += 1;
            } else if used > desc {
                break;
            }
        }
        desc
    }
}

impl State {
    /// The processes `pid` has open on `p`'s device, in open order.
    fn procs_of(&self, p: u32, pid: i32) -> Vec<u32> {
        let device = self.procs[&p].device;
        let mut ids: Vec<u32> = self.procs.iter().filter(|(_, q)| q.device == device && q.pid == pid).map(|(&id, _)| id).collect();
        ids.sort_unstable();
        ids
    }

    /// Calls and oneways to `p` not yet over: a call until its reply, a oneway until
    /// it is read.
    fn outstanding(&self, p: u32) -> bool {
        self.txns.values().any(|t| t.to_proc == p && t.node.is_some())
    }

    #[track_caller]
    fn proc(&mut self, p: u32) -> &mut Proc {
        self.procs.get_mut(&p).expect("live process")
    }

    fn new_node(&mut self, owner: u32, ptr: u64, cookie: u64, flags: u32) -> NodeId {
        let id = self.next_node;
        self.next_node += 1;
        self.nodes.insert(
            id,
            Node {
                owner: Some(owner),
                ptr,
                cookie,
                flags,
                refs: 0,
                strong_refs: 0,
                local_strong: 0,
                local_weak: 0,
                told_strong: false,
                told_weak: false,
                pending_strong: false,
                pending_weak: false,
                queued: false,
                async_busy: false,
                async_todo: VecDeque::new(),
                holders: Vec::new(),
            },
        );
        self.proc(owner).nodes.insert(ptr, id);
        id
    }

    /// Queue the node for its owner if the counts now say something new. `here` is the
    /// thread that caused it when that thread belongs to the owner: the news then
    /// travels with what the thread reads next, and wakes nobody.
    fn node_changed(&mut self, id: NodeId, here: Option<(u32, i32)>) {
        let n = &self.nodes[&id];
        let Some(owner) = n.owner else {
            self.drop_if_unused(id);
            return;
        };
        let (want_s, want_w) = (n.wants_strong(), n.wants_weak());
        if n.queued || (want_s == n.told_strong && want_w == n.told_weak) {
            if !want_w && !n.told_weak && !n.queued {
                self.drop_if_unused(id);
            }
            return;
        }
        self.nodes.get_mut(&id).expect("node").queued = true;
        match here {
            Some((p, tid)) if p == owner => self.proc(p).thread(tid).todo.push_back(Work::Node(id)),
            _ => self.proc(owner).queue(Work::Node(id)),
        }
    }

    fn drop_if_unused(&mut self, id: NodeId) {
        let n = &self.nodes[&id];
        if n.refs != 0 || n.local_strong != 0 || n.local_weak != 0 || n.queued || n.async_pending() {
            return;
        }
        if let Some(owner) = n.owner {
            if n.told_weak || n.told_strong {
                return;
            }
            let ptr = n.ptr;
            if let Some(proc) = self.procs.get_mut(&owner) {
                proc.nodes.remove(&ptr);
            }
        }
        self.nodes.remove(&id);
    }

    fn node_done(&mut self, p: u32, ptr: u64, cookie: u64, strong: bool) {
        let Some(&id) = self.proc(p).nodes.get(&ptr) else { return };
        let n = self.nodes.get_mut(&id).expect("node");
        if n.cookie != cookie {
            return;
        }
        if strong {
            if !n.pending_strong {
                return;
            }
            n.pending_strong = false;
            n.local_strong -= 1;
        } else {
            if !n.pending_weak {
                return;
            }
            n.pending_weak = false;
            n.local_weak -= 1;
        }
        self.node_changed(id, None);
    }

    /// The handle `p` has for `node`, made if needed.
    fn handle_for(&mut self, p: u32, node: NodeId) -> u32 {
        if let Some(&desc) = self.proc(p).by_node.get(&node) {
            return desc;
        }
        let device = self.proc(p).device;
        let manager = self.devices[device].manager == Some(node);
        let proc = self.proc(p);
        let desc = proc.new_desc(manager);
        proc.refs.insert(desc, Ref { node, strong: 0, weak: 0, death: None });
        proc.by_node.insert(node, desc);
        let n = self.nodes.get_mut(&node).expect("node");
        n.refs += 1;
        n.holders.push(p);
        desc
    }

    fn handle_inc(&mut self, p: u32, desc: u32, strong: bool, here: Option<(u32, i32)>) {
        let r = self.proc(p).refs.get_mut(&desc).expect("handle");
        let node = r.node;
        let first = if strong {
            r.strong += 1;
            r.strong == 1
        } else {
            r.weak += 1;
            false
        };
        if first {
            self.nodes.get_mut(&node).expect("node").strong_refs += 1;
        }
        self.node_changed(node, here);
    }

    fn handle_dec(&mut self, p: u32, desc: u32, strong: bool) {
        let Some(r) = self.proc(p).refs.get_mut(&desc) else { return };
        let node = r.node;
        if strong {
            if r.strong == 0 {
                return;
            }
            r.strong -= 1;
            if r.strong == 0 {
                self.nodes.get_mut(&node).expect("node").strong_refs -= 1;
            }
        } else {
            if r.weak == 0 {
                return;
            }
            r.weak -= 1;
        }
        let r = &self.proc(p).refs[&desc];
        if r.strong == 0 && r.weak == 0 {
            self.drop_handle(p, desc);
        } else {
            self.node_changed(node, None);
        }
    }

    fn drop_handle(&mut self, p: u32, desc: u32) {
        let proc = self.proc(p);
        let Some(r) = proc.refs.remove(&desc) else { return };
        proc.by_node.remove(&r.node);
        let n = self.nodes.get_mut(&r.node).expect("node");
        n.refs -= 1;
        if r.strong > 0 {
            n.strong_refs -= 1;
        }
        n.holders.retain(|&h| h != p);
        self.node_changed(r.node, None);
    }

    fn change_handle(&mut self, p: u32, desc: u32, up: bool, strong: bool) {
        let device = self.proc(p).device;
        if !self.proc(p).refs.contains_key(&desc) {
            // Handle 0 needs no introduction: it is the device's.
            let Some(manager) = self.devices[device].manager.filter(|_| desc == 0 && up) else { return };
            if self.nodes[&manager].owner == Some(p) {
                return;
            }
            self.handle_for(p, manager);
        }
        if up {
            self.handle_inc(p, desc, strong, None);
        } else {
            self.handle_dec(p, desc, strong);
        }
    }

    fn release_held(&mut self, p: u32, held: &[Held]) {
        for item in held {
            match *item {
                Held::Local { node, strong } => {
                    let n = self.nodes.get_mut(&node).expect("node");
                    if strong {
                        n.local_strong -= 1;
                    } else {
                        n.local_weak -= 1;
                    }
                    self.node_changed(node, None);
                }
                Held::Handle { desc, strong } => self.handle_dec(p, desc, strong),
            }
        }
    }

    /// Do what `steps` say, in order, stopping at the first that fails. `extra` is the
    /// receiver's copy of the sender's buffers, which it will find at `extra_addr` and
    /// which starts `extra_at` into the receive buffer.
    fn translate(
        &mut self,
        p: u32,
        target: u32,
        tid: i32,
        accepts_fds: bool,
        data: &mut [u8],
        extra: &mut [u8],
        (extra_at, extra_addr): (usize, u64),
        steps: &[Step],
        loads: Vec<Load>,
        files: &mut Vec<Pending>,
    ) -> Result<Vec<Held>, (Fail, Vec<Held>)> {
        let mut held = Vec::new();
        for (step, load) in steps.iter().zip(loads) {
            match *step {
                Step::Bad(errno) => return Err((failed(errno), held)),
                Step::Binder { at, strong, flags, ptr: binder, cookie } => {
                    let existing = self.proc(p).nodes.get(&binder).copied();
                    let node = match existing {
                        Some(id) if self.nodes[&id].cookie != cookie => return Err((failed(EINVAL), held)),
                        Some(id) => id,
                        None => self.new_node(p, binder, cookie, flags),
                    };
                    let desc = self.handle_for(target, node);
                    self.handle_inc(target, desc, strong, Some((p, tid)));
                    held.push(Held::Handle { desc, strong });
                    write_flat(data, at, if strong { BINDER_TYPE_HANDLE } else { BINDER_TYPE_WEAK_HANDLE }, u64::from(desc), 0);
                }
                Step::Handle { at, strong, handle } => {
                    let ty = if strong { BINDER_TYPE_HANDLE } else { BINDER_TYPE_WEAK_HANDLE };
                    let Some(r) = self.proc(p).refs.get(&handle) else {
                        return Err((failed(EINVAL), held));
                    };
                    let node = r.node;
                    let n = self.nodes.get_mut(&node).expect("node");
                    if n.owner == Some(target) {
                        if strong {
                            n.local_strong += 1;
                        } else {
                            n.local_weak += 1;
                        }
                        let (ptr, cookie) = (n.ptr, n.cookie);
                        held.push(Held::Local { node, strong });
                        write_flat(data, at, if strong { BINDER_TYPE_BINDER } else { BINDER_TYPE_WEAK_BINDER }, ptr, cookie);
                        self.node_changed(node, None);
                    } else {
                        let desc = self.handle_for(target, node);
                        self.handle_inc(target, desc, strong, None);
                        held.push(Held::Handle { desc, strong });
                        write_flat(data, at, ty, u64::from(desc), 0);
                    }
                }
                Step::Fd { at, .. } => {
                    if !accepts_fds {
                        return Err((failed(EPERM), held));
                    }
                    let Load::File(file) = load else { unreachable!("loaded with its step") };
                    let file = match file {
                        Ok(file) => file,
                        Err(errno) => return Err((failed(-errno), held)),
                    };
                    // Flags and cookie stay as sent; the fd comes with the read.
                    data[at + 8..at + 16].fill(0);
                    files.push(Pending { at: at + 8, file, array: false });
                }
                Step::Buffer { .. } => {
                    let Load::Bytes(bytes) = load else { unreachable!("loaded with its step") };
                    match bytes {
                        Ok(bytes) => objects::place(step, &bytes, data, extra, extra_addr),
                        Err(errno) => return Err((failed(-errno), held)),
                    }
                }
                Step::FdArray { sg, .. } => {
                    if !accepts_fds {
                        return Err((failed(EPERM), held));
                    }
                    let Load::Files(array) = load else { unreachable!("loaded with its step") };
                    let array = match array {
                        Ok(array) => array,
                        Err(errno) => return Err((failed(-errno), held)),
                    };
                    for (i, file) in array.into_iter().enumerate() {
                        match file {
                            Ok(file) => files.push(Pending { at: extra_at + sg as usize + i * 4, file, array: true }),
                            Err(errno) => return Err((failed(-errno), held)),
                        }
                    }
                }
            }
        }
        Ok(held)
    }

    fn fail(&mut self, p: u32, tid: i32, fail: Fail, in_reply_to: Option<TxnId>) {
        let proc = self.proc(p);
        let t = proc.thread(tid);
        let ext = ExtError { id: t.ext.id, command: fail.br, param: -fail.errno as i32 };
        // Either way the rest of this write waits until the thread has read the news.
        t.error_queued = true;
        match in_reply_to {
            // The replier's part is done, and its own record stays clean: it is the
            // caller who hears of the failure, and asks what it was.
            Some(request) => {
                proc.queue_thread(tid, Work::Error(BR_TRANSACTION_COMPLETE));
                self.fail_caller(request, fail.br, Some(ext));
            }
            None => {
                t.ext = ext;
                proc.queue_thread(tid, Work::Error(fail.br));
            }
        }
    }

    /// Tell whoever waits on `id` that it ended with `br`. If its caller is gone, the
    /// failure travels up the chain to the first that is not. A death leaves no
    /// extended error, a refused reply does.
    fn fail_caller(&mut self, mut id: TxnId, br: u32, ext: Option<ExtError>) {
        loop {
            let t = self.txns.remove(&id).expect("transaction");
            self.detach_buffer(&t);
            if let Some((p, tid)) = t.from {
                if let Some(proc) = self.procs.get_mut(&p) {
                    proc.thread(tid).stack = t.from_parent;
                    if let Some(ext) = ext {
                        proc.thread(tid).ext = ext;
                    }
                    proc.queue_thread(tid, Work::Error(br));
                    return;
                }
            }
            match t.from_parent {
                Some(next) => id = next,
                None => return,
            }
        }
    }

    /// `t` is over. A buffer the guest has seen is the guest's to free; one it never
    /// saw has nobody else to go to.
    fn detach_buffer(&mut self, t: &Txn) {
        let Some(off) = t.buffer else { return };
        let Some(area) = self.procs.get_mut(&t.to_proc).and_then(|p| p.area.as_mut()) else { return };
        let Some(b) = area.bufs.get_mut(off) else { return };
        b.txn = None;
        if !area.bufs.delivered(off) {
            let buf = area.bufs.revoke(off).expect("checked");
            area.alloc.release(off);
            self.release_held(t.to_proc, &buf.held);
        }
    }

    fn transaction(&mut self, p: u32, tid: i32, request: Request) {
        let reply = request.reply;
        let id = self.next_error;
        self.next_error += 1;
        // Every transaction leaves its mark, success included.
        self.proc(p).thread(tid).ext = ExtError { id, command: BR_OK, param: 0 };
        let in_reply_to = if reply { self.proc(p).thread(tid).stack } else { None };
        if let Err(fail) = self.try_transaction(p, tid, request) {
            let valid = in_reply_to.filter(|t| self.txns.get(t).is_some_and(|t| t.to_thread == Some(tid)));
            if let (true, Some(id)) = (reply, valid) {
                if self.proc(p).thread(tid).stack == Some(id) {
                    self.proc(p).thread(tid).stack = self.txns[&id].to_parent;
                }
            }
            self.fail(p, tid, fail, valid);
        }
    }

    fn try_transaction(&mut self, p: u32, tid: i32, request: Request) -> Result<(), Fail> {
        let Request { tr, data, offsets, extra, reply, steps, loads } = request;
        let oneway = !reply && tr.flags & TF_ONE_WAY != 0;
        let mut to_thread = None;
        let mut node = None;
        let mut in_reply_to = None;
        let target;
        let accepts_fds;
        if reply {
            let top = self.proc(p).thread(tid).stack.ok_or(failed(EPROTO))?;
            let t = &self.txns[&top];
            if t.to_thread != Some(tid) {
                return Err(failed(EPROTO));
            }
            accepts_fds = t.flags & TF_ACCEPT_FDS != 0;
            let (from_proc, from_tid) = t.from.ok_or(dead(EPROTO))?;
            let caller_ok = self.procs.get_mut(&from_proc).is_some_and(|f| f.thread(from_tid).stack == Some(top));
            if !caller_ok {
                return Err(failed(EPROTO));
            }
            target = from_proc;
            to_thread = Some(from_tid);
            in_reply_to = Some(top);
        } else {
            let id = self.target_node(p, tr.target as u32)?;
            target = self.nodes[&id].owner.ok_or(dead(EINVAL))?;
            accepts_fds = self.nodes[&id].flags & FLAT_BINDER_FLAG_ACCEPTS_FDS != 0;
            node = Some(id);
            if !oneway {
                let t = self.proc(p).thread(tid);
                if matches!(t.todo.front(), Some(Work::Txn(_))) {
                    return Err(failed(EPROTO));
                }
                let mut walk = t.stack;
                if let Some(top) = walk {
                    if self.txns[&top].to_thread != Some(tid) {
                        return Err(failed(EPROTO));
                    }
                }
                while let Some(id) = walk {
                    let t = &self.txns[&id];
                    if let Some((proc, thread)) = t.from {
                        if proc == target {
                            to_thread = Some(thread);
                            break;
                        }
                    }
                    walk = t.from_parent;
                }
            }
        }

        if !reply && self.proc(target).frozen {
            let to = self.proc(target);
            if !oneway {
                to.sync_recv = true;
                return Err(Fail { br: BR_FROZEN_REPLY, errno: 0 });
            }
            to.async_recv = true;
        }

        let wants_secctx = node.is_some_and(|n| self.nodes[&n].flags & FLAT_BINDER_FLAG_TXN_SECURITY_CTX != 0);
        let secctx = wants_secctx.then(|| self.proc(p).secctx.clone());
        let (data_size, offsets_size) = (tr.data_size, tr.offsets_size);
        let sized = align8(data_size).checked_add(align8(offsets_size)).and_then(|n| n.checked_add(align8(extra)));
        let secctx_at = sized.unwrap_or(0);
        let total = sized.and_then(|n| n.checked_add(secctx.as_ref().map_or(0, |s| align8(s.len() as u64))));
        let sender_pid = self.proc(p).pid;
        let (off, suspect) = self.allocate(target, total, oneway, sender_pid)?;
        let spam = suspect && self.proc(p).spam_detection;

        let undo = |st: &mut State| {
            if let Some(area) = st.proc(target).area.as_mut() {
                area.alloc.release(off);
            }
        };
        let (mut data, offsets) = match (data, offsets) {
            (Ok(data), Ok(offsets)) => (data, offsets),
            _ => {
                undo(self);
                return Err(failed(EFAULT));
            }
        };
        let sm = if self.watch_manager && !reply && !oneway && tr.target == 0 && matches!(tr.code, 1..=3)
            && node == self.devices[self.procs[&p].device].manager
        {
            smwatch::parse_request(&data).map(|name| (tr.code, name))
        } else {
            None
        };
        let sm_status = if self.watch_manager && in_reply_to.is_some_and(|id| self.txns[&id].sm.is_some()) {
            smwatch::parse_reply_status(&data)
        } else {
            None
        };
        let mut extra_bytes = vec![0u8; extra as usize];
        let extra_at = (align8(data_size) + align8(offsets_size)) as usize;
        let base = self.proc(target).area.as_ref().and_then(|a| a.bufs.base()).expect("allocated");
        let extra_addr = base + off as u64 + extra_at as u64;
        let mut files = Vec::new();
        let place = (extra_at, extra_addr);
        let translated = self.translate(p, target, tid, accepts_fds, &mut data, &mut extra_bytes, place, &steps, loads, &mut files);
        let mut held = match translated {
            Ok(held) => held,
            Err((fail, held)) => {
                self.release_held(target, &held);
                undo(self);
                return Err(fail);
            }
        };
        // M4-04: a call holds its target strong until the receiver frees the buffer, as
        // binder_get_node_refs_for_txn's local strong ref does until
        // binder_transaction_buffer_release. Without it the caller could drop its handle
        // behind the call, its owner read BR_RELEASE/BR_DECREFS beside BR_TRANSACTION,
        // and free the object a binder thread was about to attemptIncStrong
        // (system_suspend: "Scudo ERROR: invalid chunk state when deallocating" under
        // IPCThreadState::executeCommand). Counted only: no news to the owner, as with
        // the kernel's NULL target_list; the release goes through node_changed.
        if let (false, Some(target_node)) = (reply, node) {
            self.nodes.get_mut(&target_node).expect("target").local_strong += 1;
            held.push(Held::Local { node: target_node, strong: true });
        }

        let id = self.next_txn;
        self.next_txn += 1;
        let secctx_ptr;
        {
            let area = self.proc(target).area.as_mut().expect("allocated");
            area.space.write(off, &data);
            area.space.write(off + align8(data_size) as usize, &offsets);
            area.space.write(off + extra_at, &extra_bytes);
            secctx_ptr = secctx.as_ref().map(|s| {
                area.space.write(off + secctx_at as usize, s);
                off as u64 + secctx_at
            });
            area.bufs.grant(
                off,
                Buf {
                    size: total.unwrap_or(0) as usize,
                    oneway,
                    node: if oneway { node } else { None },
                    txn: (!oneway && !reply).then_some(id),
                    clear: tr.flags & TF_CLEAR_BUF != 0,
                    sender_pid,
                    held,
                    close: Vec::new(),
                },
            );
        }
        let sender_euid = self.proc(p).opener.euid();
        let from = (!reply && !oneway).then_some((p, tid));
        let stack = self.proc(p).thread(tid).stack;
        self.txns.insert(
            id,
            Txn {
                from,
                from_parent: if from.is_some() { stack } else { None },
                to_proc: target,
                to_thread,
                to_parent: None,
                node,
                code: tr.code,
                flags: tr.flags,
                sender_pid,
                sender_euid,
                buffer: Some(off),
                data_size,
                offsets_size,
                secctx: secctx_ptr,
                files,
                sm,
            },
        );

        if reply {
            let request = in_reply_to.expect("reply");
            let (from_proc, from_tid) = (target, to_thread.expect("reply"));
            let old = self.txns.remove(&request).expect("request");
            self.detach_buffer(&old);
            self.proc(p).thread(tid).stack = old.to_parent;
            self.proc(p).queue_thread(tid, Work::Complete { spam: false });
            let caller = self.proc(from_proc);
            caller.thread(from_tid).stack = old.from_parent;
            caller.queue_thread(from_tid, Work::Txn(id));
            if let (Some((code, name)), Some(status)) = (old.sm, sm_status) {
                let op = match code {
                    1 => "getService",
                    2 => "checkService",
                    3 => "addService",
                    _ => unreachable!("observed service manager code"),
                };
                if self.manager_events.len() == 4096 {
                    self.manager_events.pop_front();
                }
                self.manager_events.push_back(ManagerEvent {
                    op, name, pid: old.sender_pid, status, object: code != 3 && offsets_size > 0,
                });
            }
        } else if oneway {
            self.proc(p).queue_thread(tid, Work::Complete { spam });
            let n = self.nodes.get_mut(&node.expect("target")).expect("node");
            if n.async_busy {
                n.async_todo.push_back(id);
            } else {
                n.async_busy = true;
                self.proc(target).queue(Work::Txn(id));
            }
        } else {
            let sender = self.proc(p).thread(tid);
            sender.stack = Some(id);
            // Nothing to wake for: it goes out with the reply.
            sender.todo.push_back(Work::Complete { spam: false });
            match to_thread {
                Some(thread) => self.proc(target).queue_thread(thread, Work::Txn(id)),
                None => self.proc(target).queue(Work::Txn(id)),
            }
        }
        Ok(())
    }

    fn target_node(&mut self, p: u32, handle: u32) -> Result<NodeId, Fail> {
        if handle == 0 {
            let device = self.proc(p).device;
            let manager = self.devices[device].manager.ok_or(dead(EINVAL))?;
            if self.nodes[&manager].owner == Some(p) {
                return Err(failed(EPERM));
            }
            return Ok(manager);
        }
        let r = self.proc(p).refs.get(&handle).ok_or(failed(EINVAL))?;
        Ok(r.node)
    }

    fn allocate(&mut self, target: u32, total: Option<u64>, oneway: bool, sender: i32) -> Result<(usize, bool), Fail> {
        let area = self.proc(target).area.as_mut().ok_or(dead(ESRCH))?;
        if area.bufs.base().is_none() {
            return Err(dead(ESRCH));
        }
        let total = total.filter(|&n| n <= area.alloc.size() as u64).ok_or(failed(ENOSPC))?;
        let block = area.alloc.alloc(total as usize, oneway).ok_or(failed(ENOSPC))?;
        // Keeps the size honest: `Buf::size` is the rounded one the allocator used.
        let mut spam = false;
        if oneway {
            let size = area.alloc.size();
            if area.alloc.free_async() < size / 10 {
                let (mut count, mut bytes) = (1, block.len);
                for b in area.bufs.values().filter(|b| b.oneway && b.sender_pid == sender) {
                    count += 1;
                    bytes += b.size;
                }
                if (count > 50 || bytes > size / 4) && !area.spam_detected {
                    area.spam_detected = true;
                    spam = true;
                }
            } else {
                area.spam_detected = false;
            }
        }
        Ok((block.off, spam))
    }

    /// The guest is done with the buffer at `addr`. The fds to close come back, for the
    /// caller to do with the lock released. A stale or forged address changes nothing.
    fn free_buffer(&mut self, p: u32, addr: u64) -> Vec<i32> {
        let Some(area) = self.proc(p).area.as_mut() else { return Vec::new() };
        match area.bufs.redeem(addr) {
            Ok((off, buf)) => self.retire(p, off, buf),
            Err(_) => Vec::new(),
        }
    }

    /// A buffer is over: its bytes, its place in the area, what it held.
    fn retire(&mut self, p: u32, off: usize, buf: Buf) -> Vec<i32> {
        let area = self.proc(p).area.as_mut().expect("a buffer implies an area");
        if buf.clear {
            area.space.clear(off, buf.size);
        }
        area.alloc.release(off);
        if let Some(id) = buf.txn {
            if let Some(t) = self.txns.get_mut(&id) {
                t.buffer = None;
            }
        }
        if let Some(node) = buf.node {
            if let Some(n) = self.nodes.get_mut(&node) {
                match n.async_todo.pop_front() {
                    Some(next) => self.proc(p).queue(Work::Txn(next)),
                    None => {
                        n.async_busy = false;
                        if !n.wants_weak() && !n.told_weak && !n.told_strong {
                            self.drop_if_unused(node);
                        }
                    }
                }
            }
        }
        self.release_held(p, &buf.held);
        buf.close
    }

    /// The fds for `id` exist, or `fds` is None and there was no room. True if the
    /// transaction went into `out`. When there was no room it never happened: the
    /// receiver hears nothing unless it was waiting for this reply, a caller gets
    /// `BR_FAILED_REPLY` without an extended error, a oneway just ends (`b7`).
    fn arrive(&mut self, p: u32, tid: i32, id: TxnId, files: &[Pending], fds: Option<&[i32]>, out: &mut Vec<u8>) -> bool {
        if !self.procs.contains_key(&p) || !self.txns.contains_key(&id) {
            return false;
        }
        let Some(fds) = fds else {
            let t = &self.txns[&id];
            let (is_call, from) = (t.node.is_some(), t.from);
            if from.is_some() {
                self.fail_caller(id, BR_FAILED_REPLY, None);
                return false;
            }
            let t = self.txns.remove(&id).expect("checked");
            if let Some(off) = t.buffer {
                let area = self.proc(p).area.as_mut().expect("a buffer implies an area");
                let mut buf = area.bufs.revoke(off).expect("undelivered");
                buf.txn = None;
                self.retire(p, off, buf);
            }
            if !is_call {
                out.extend_from_slice(&BR_FAILED_REPLY.to_le_bytes());
                return true;
            }
            return false;
        };
        let off = self.txns[&id].buffer.expect("undelivered");
        let area = self.proc(p).area.as_mut().expect("a buffer implies an area");
        for (pending, fd) in files.iter().zip(fds) {
            area.space.write(off + pending.at, &(*fd as u32).to_le_bytes());
        }
        let array = files.iter().zip(fds).filter(|(pending, _)| pending.array).map(|(_, fd)| *fd);
        area.bufs.get_mut(off).expect("undelivered").close = array.collect();
        self.deliver_txn(p, tid, id, out);
        true
    }

    fn request_death(&mut self, p: u32, tid: i32, desc: u32, cookie: u64) {
        let Some(r) = self.proc(p).refs.get_mut(&desc) else { return };
        if r.death.is_some() {
            return;
        }
        let node = r.node;
        let dead = self.nodes[&node].owner.is_none();
        let phase = if dead { DeathPhase::Queued } else { DeathPhase::Armed };
        self.proc(p).refs.get_mut(&desc).expect("handle").death = Some(Death { cookie, phase });
        if dead {
            self.proc(p).queue_here(tid, Work::Dead(cookie));
        }
    }

    fn clear_death(&mut self, p: u32, tid: i32, desc: u32, cookie: u64) {
        let proc = self.proc(p);
        let Some(r) = proc.refs.get_mut(&desc) else { return };
        if r.death.as_ref().is_none_or(|d| d.cookie != cookie) {
            return;
        }
        let phase = r.death.take().expect("checked").phase;
        match phase {
            DeathPhase::Armed => proc.queue_here(tid, Work::ClearDone(cookie)),
            DeathPhase::Queued => {
                // Still on a list: the news it carried is no longer wanted.
                for list in [&mut proc.todo] {
                    if let Some(slot) = list.iter_mut().find(|w| matches!(w, Work::Dead(c) if *c == cookie)) {
                        *slot = Work::ClearDone(cookie);
                        return;
                    }
                }
                for t in proc.threads.values_mut() {
                    if let Some(slot) = t.todo.iter_mut().find(|w| matches!(w, Work::Dead(c) if *c == cookie)) {
                        *slot = Work::ClearDone(cookie);
                        return;
                    }
                }
            }
            DeathPhase::Delivered => {
                if let Some(entry) = proc.delivered.iter_mut().find(|(c, _)| *c == cookie) {
                    entry.1 = true;
                }
            }
        }
    }

    fn dead_done(&mut self, p: u32, tid: i32, cookie: u64) {
        let proc = self.proc(p);
        let Some(at) = proc.delivered.iter().position(|(c, _)| *c == cookie) else { return };
        let (_, cleared) = proc.delivered.remove(at);
        if cleared {
            proc.queue_here(tid, Work::ClearDone(cookie));
        }
    }

    /// Take work off the lists into `out`, until a transaction goes out, a death does,
    /// room runs short, or there is nothing left.
    fn drain(&mut self, p: u32, tid: i32, for_proc: bool, out: &mut Vec<u8>, end: u64) -> Drained {
        loop {
            if end.wrapping_sub(out.len() as u64) < MIN_READ {
                return Drained::Stopped;
            }
            let proc = self.proc(p);
            let work = match proc.thread(tid).todo.pop_front() {
                Some(work) => work,
                None => {
                    proc.thread(tid).kick = false;
                    let more = if for_proc { proc.todo.pop_front() } else { None };
                    match more {
                        Some(work) => work,
                        None => return Drained::Empty,
                    }
                }
            };
            match work {
                Work::Complete { spam } => {
                    let br = if spam { BR_ONEWAY_SPAM_SUSPECT } else { BR_TRANSACTION_COMPLETE };
                    out.extend_from_slice(&br.to_le_bytes());
                }
                Work::Error(br) => {
                    proc.thread(tid).error_queued = false;
                    out.extend_from_slice(&br.to_le_bytes());
                }
                Work::Node(id) => self.tell_node(p, id, out),
                Work::Dead(cookie) => {
                    self.deliver_death(p, cookie, out);
                    return Drained::Stopped;
                }
                Work::ClearDone(cookie) => {
                    out.extend_from_slice(&BR_CLEAR_DEATH_NOTIFICATION_DONE.to_le_bytes());
                    out.extend_from_slice(&cookie.to_le_bytes());
                }
                Work::Txn(id) => {
                    let files = std::mem::take(&mut self.txns.get_mut(&id).expect("queued").files);
                    if !files.is_empty() {
                        return Drained::Files(id, files);
                    }
                    self.deliver_txn(p, tid, id, out);
                    return Drained::Stopped;
                }
            }
        }
    }

    fn deliver_death(&mut self, p: u32, cookie: u64, out: &mut Vec<u8>) {
        let proc = self.proc(p);
        for r in proc.refs.values_mut() {
            if let Some(d) = r.death.as_mut().filter(|d| d.cookie == cookie && d.phase == DeathPhase::Queued) {
                d.phase = DeathPhase::Delivered;
                break;
            }
        }
        proc.delivered.push((cookie, false));
        out.extend_from_slice(&BR_DEAD_BINDER.to_le_bytes());
        out.extend_from_slice(&cookie.to_le_bytes());
    }

    fn tell_node(&mut self, p: u32, id: NodeId, out: &mut Vec<u8>) {
        let n = self.nodes.get_mut(&id).expect("queued node");
        n.queued = false;
        let (want_s, want_w) = (n.wants_strong(), n.wants_weak());
        let (ptr, cookie) = (n.ptr, n.cookie);
        let mut say = |br: u32| {
            out.extend_from_slice(&br.to_le_bytes());
            out.extend_from_slice(&ptr.to_le_bytes());
            out.extend_from_slice(&cookie.to_le_bytes());
        };
        if want_w && !n.told_weak {
            n.told_weak = true;
            n.pending_weak = true;
            n.local_weak += 1;
            say(BR_INCREFS);
        }
        if want_s && !n.told_strong {
            n.told_strong = true;
            n.pending_strong = true;
            n.local_strong += 1;
            say(BR_ACQUIRE);
        }
        if !want_s && n.told_strong {
            n.told_strong = false;
            say(BR_RELEASE);
        }
        if !want_w && n.told_weak {
            n.told_weak = false;
            say(BR_DECREFS);
        }
        // A oneway's buffer still names the node until its BC_FREE_BUFFER: `retire`
        // lets it go then (M3-03: system_server's first seconds freed one after the
        // last handle went, and the lookup there panicked the service).
        if !want_w && !n.async_pending() {
            let ptr = n.ptr;
            self.proc(p).nodes.remove(&ptr);
            self.nodes.remove(&id);
        }
    }

    fn deliver_txn(&mut self, p: u32, tid: i32, id: TxnId, out: &mut Vec<u8>) {
        let t = &self.txns[&id];
        let oneway = t.oneway();
        let is_call = t.node.is_some();
        let (target, cookie) = t.node.map_or((0, 0), |n| {
            let n = &self.nodes[&n];
            (n.ptr, n.cookie)
        });
        let live_sender = t.from.is_some_and(|(proc, _)| self.procs.contains_key(&proc));
        let sender_pid = if live_sender { t.sender_pid } else { 0 };
        let (buffer, code, flags, euid) = (t.buffer, t.code, t.flags, t.sender_euid);
        let (data_size, offsets_size, secctx) = (t.data_size, t.offsets_size, t.secctx);

        let proc = self.proc(p);
        let area = proc.area.as_mut().expect("a buffer implies an area");
        let base = area.bufs.base().expect("a buffer implies a mapping");
        let off = buffer.expect("undelivered") as u64;
        area.bufs.deliver(off as usize).expect("undelivered");
        let tr = TxnData {
            target,
            cookie,
            code,
            flags,
            sender_pid,
            sender_euid: euid,
            data_size,
            offsets_size,
            buffer: base + off,
            offsets: base + off + align8(data_size),
        };
        let br = match (is_call, secctx) {
            (false, _) => BR_REPLY,
            (true, Some(_)) => BR_TRANSACTION_SEC_CTX,
            (true, None) => BR_TRANSACTION,
        };
        out.extend_from_slice(&br.to_le_bytes());
        out.extend_from_slice(&tr.encode());
        if let (true, Some(at)) = (is_call, secctx) {
            out.extend_from_slice(&(base + at).to_le_bytes());
        }

        if is_call && !oneway {
            let th = proc.thread(tid);
            let parent = th.stack;
            th.stack = Some(id);
            let t = self.txns.get_mut(&id).expect("transaction");
            t.to_thread = Some(tid);
            t.to_parent = parent;
        } else {
            if let Some(area) = proc.area.as_mut() {
                if let Some(b) = area.bufs.get_mut(off as usize) {
                    b.txn = None;
                }
            }
            self.txns.remove(&id);
        }
    }

    /// A thread is gone: whatever waited on it hears so, whatever it waited on forgets it.
    fn release_thread(&mut self, p: u32, tid: i32) {
        let Some(mut t) = self.proc(p).threads.remove(&tid) else { return };
        let mut failing = None;
        let mut walk = t.stack;
        while let Some(id) = walk {
            let txn = self.txns.get_mut(&id).expect("transaction");
            if txn.to_proc == p && txn.to_thread == Some(tid) {
                failing = Some(id);
                txn.to_thread = None;
                walk = txn.to_parent;
            } else {
                txn.from = None;
                walk = txn.from_parent;
            }
        }
        if let Some(id) = failing {
            self.fail_caller(id, BR_DEAD_REPLY, None);
        }
        while let Some(work) = t.todo.pop_front() {
            self.drop_work(work);
        }
        self.proc(p).waiting.retain(|&w| w != tid);
    }

    fn drop_work(&mut self, work: Work) {
        if let Work::Txn(id) = work {
            let Some(t) = self.txns.get(&id) else { return };
            if t.from.is_some() {
                self.fail_caller(id, BR_DEAD_REPLY, None);
            } else {
                let t = self.txns.remove(&id).expect("checked");
                self.detach_buffer(&t);
            }
        } else if let Work::Node(id) = work {
            if let Some(n) = self.nodes.get_mut(&id) {
                n.queued = false;
            }
        }
    }

    fn release_proc(&mut self, p: u32) {
        if !self.procs.contains_key(&p) {
            return;
        }
        let device = self.proc(p).device;
        if self.devices[device].manager.is_some_and(|n| self.nodes[&n].owner == Some(p)) {
            self.devices[device].manager = None;
        }
        let tids: Vec<i32> = self.proc(p).threads.keys().copied().collect();
        // Threads still in a call read this as the end of their file.
        for &tid in &tids {
            if let Some(waker) = self.proc(p).threads.get(&tid).and_then(|t| t.asleep.as_ref()) {
                waker.wake();
            }
        }
        for tid in tids {
            self.release_thread(p, tid);
        }
        while let Some(work) = self.proc(p).todo.pop_front() {
            self.drop_work(work);
        }

        // Buffers first: they hold references to this process's own nodes.
        let bufs: Vec<Buf> = self.proc(p).area.as_mut().map_or(Vec::new(), |a| a.bufs.drain());
        for buf in bufs {
            if let Some(id) = buf.txn {
                if let Some(t) = self.txns.get_mut(&id) {
                    t.buffer = None;
                }
            }
            self.release_held(p, &buf.held);
        }
        let nodes: Vec<NodeId> = self.proc(p).nodes.values().copied().collect();
        for id in nodes {
            self.kill_node(id);
        }
        let descs: Vec<u32> = self.proc(p).refs.keys().copied().collect();
        for desc in descs {
            self.drop_handle(p, desc);
        }
        self.procs.remove(&p);
    }

    /// The owner of `id` is gone. Holders of a handle hear about it if they asked.
    fn kill_node(&mut self, id: NodeId) {
        let n = self.nodes.get_mut(&id).expect("node");
        n.owner = None;
        n.local_strong = 0;
        n.local_weak = 0;
        n.queued = false;
        let pending: Vec<TxnId> = n.async_todo.drain(..).collect();
        let holders = n.holders.clone();
        for t in pending {
            self.drop_work(Work::Txn(t));
        }
        for holder in holders {
            let proc = self.proc(holder);
            let Some(&desc) = proc.by_node.get(&id) else { continue };
            let r = proc.refs.get_mut(&desc).expect("handle");
            if let Some(d) = r.death.as_mut().filter(|d| d.phase == DeathPhase::Armed) {
                d.phase = DeathPhase::Queued;
                let cookie = d.cookie;
                proc.queue(Work::Dead(cookie));
            }
        }
        self.drop_if_unused(id);
    }
}
