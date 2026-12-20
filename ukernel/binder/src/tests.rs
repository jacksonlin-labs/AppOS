//! The state machine on its own, driven from one thread with non-blocking reads. What
//! a real kernel does in the same places is the business of `golden/`; these tests pin
//! the bookkeeping those transcripts cannot see, and keep a failure close to its cause.

use crate::uapi::*;
use crate::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

const EAGAIN: i64 = -11;
const EBUSY: i64 = -16;
const EFAULT: i64 = -14;
const EPERM: i64 = -1;
const EINVAL: i64 = -22;
const EINTR: i64 = -4;
const EBADF: i64 = -9;

const AREA: usize = 64 * 1024;
const AREA_BASE: u64 = 0x7000_0000;
const WORK: u64 = 0x1000;
const CMDS: u64 = 0x2000;
const READ: u64 = 0x3000;
const DATA: u64 = 0x5000;

#[derive(Default)]
struct Mem(Mutex<BTreeMap<u64, u8>>);

impl Mem {
    fn set(&self, addr: u64, data: &[u8]) {
        let mut mem = self.0.lock().unwrap();
        for (i, b) in data.iter().enumerate() {
            mem.insert(addr + i as u64, *b);
        }
    }

    fn get(&self, addr: u64, out: &mut [u8]) -> bool {
        let mem = self.0.lock().unwrap();
        for (i, b) in out.iter_mut().enumerate() {
            match mem.get(&(addr + i as u64)) {
                Some(v) => *b = *v,
                None => return false,
            }
        }
        true
    }
}

struct Fixed(u32);

impl Opener for Fixed {
    fn euid(&self) -> u32 {
        self.0
    }
}

/// Shared with its `Peer`, so a test can look at what the guest would read.
struct Seen(Arc<Mutex<Vec<u8>>>);

impl BufferSpace for Seen {
    fn write(&mut self, off: usize, data: &[u8]) {
        self.0.lock().unwrap()[off..off + data.len()].copy_from_slice(data);
    }
    fn clear(&mut self, off: usize, len: usize) {
        self.0.lock().unwrap()[off..off + len].fill(0);
    }
}

/// A file on the driver's side. It counts itself out when dropped.
struct TestFile(Arc<AtomicI32>);

impl Drop for TestFile {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Wakes(AtomicU32);

impl Waker for Wakes {
    fn wake(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl PollLevel for Wakes {
    fn raise(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// One guest thread of a process.
struct Th {
    pid: i32,
    tid: i32,
    euid: u32,
    mem: Mem,
    waker: Arc<Wakes>,
    sleep: Sleep,
    /// Files taken from this thread and not yet let go of.
    files: Arc<AtomicI32>,
    installed: AtomicI32,
    room: AtomicBool,
    closed: Mutex<Vec<i32>>,
}

impl Caller for Th {
    fn pid(&self) -> i32 {
        self.pid
    }
    fn tid(&self) -> i32 {
        self.tid
    }
    fn euid(&self) -> u32 {
        self.euid
    }
    fn read_mem(&self, addr: u64, out: &mut [u8]) -> Result<(), i64> {
        if self.mem.get(addr, out) {
            Ok(())
        } else {
            Err(EFAULT)
        }
    }
    fn read_mem_short(&self, addr: u64, out: &mut [u8]) -> usize {
        if self.mem.get(addr, out) {
            return out.len();
        }
        (0..out.len()).find(|&n| !self.mem.get(addr + n as u64, &mut [0])).unwrap_or(0)
    }
    fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        self.mem.set(addr, data);
        Ok(())
    }
    fn waker(&self) -> Arc<dyn Waker> {
        self.waker.clone()
    }
    fn sleep(&self) -> Sleep {
        self.sleep
    }
    fn take_fd(&self, fd: i32) -> Result<GuestFile, i64> {
        if !(0..1000).contains(&fd) {
            return Err(-9);
        }
        self.files.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(TestFile(self.files.clone())))
    }
    fn install_fd(&self, _file: &GuestFile) -> Result<i32, i64> {
        if !self.room.load(Ordering::Relaxed) {
            return Err(-24);
        }
        Ok(100 + self.installed.fetch_add(1, Ordering::Relaxed))
    }
    fn close_fd(&self, fd: i32) {
        self.closed.lock().unwrap().push(fd);
    }
}

/// What comes back from a read, decoded.
#[derive(Debug, PartialEq, Eq)]
enum Br {
    Noop,
    Spawn,
    Complete,
    SpamSuspect,
    Failed,
    Dead,
    Transaction(TxnData),
    Reply(TxnData),
    Increfs(u64),
    Acquire(u64),
    Release(u64),
    Decrefs(u64),
    DeadBinder(u64),
    ClearDone(u64),
}

struct Peer {
    driver: Arc<Driver>,
    proc: ProcId,
    th: Th,
    level: Arc<Wakes>,
    area: Arc<Mutex<Vec<u8>>>,
}

fn thread(pid: i32, tid: i32, euid: u32) -> Th {
    let mem = Mem::default();
    mem.set(CMDS, &[0; 4096]);
    mem.set(DATA, &[0; 256]);
    Th {
        pid,
        tid,
        euid,
        mem,
        waker: Arc::new(Wakes(AtomicU32::new(0))),
        sleep: Sleep::Interrupted,
        files: Arc::new(AtomicI32::new(0)),
        installed: AtomicI32::new(0),
        room: AtomicBool::new(true),
        closed: Mutex::new(Vec::new()),
    }
}

fn open(driver: &Arc<Driver>, device: usize, pid: i32, euid: u32) -> Peer {
    let th = thread(pid, pid, euid);
    let proc = driver.open(device, &th, Arc::new(Fixed(euid)), b"u:r:test:s0");
    let level = Arc::new(Wakes(AtomicU32::new(0)));
    driver.set_level(proc, level.clone());
    driver.check_mmap(proc, &th, AREA as u64, 1).unwrap();
    let area = Arc::new(Mutex::new(vec![0u8; AREA]));
    driver.map_area(proc, Box::new(Seen(area.clone())), AREA);
    driver.area_mapped(proc, AREA_BASE);
    Peer { driver: driver.clone(), proc, th, level, area }
}

struct Cmd(Vec<u8>);

impl Cmd {
    fn new() -> Cmd {
        Cmd(Vec::new())
    }
    fn word(mut self, cmd: u32) -> Cmd {
        self.0.extend_from_slice(&cmd.to_le_bytes());
        self
    }
    fn u32(mut self, cmd: u32, v: u32) -> Cmd {
        self = self.word(cmd);
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn ptr(mut self, cmd: u32, a: u64, b: u64) -> Cmd {
        self = self.word(cmd);
        self.0.extend_from_slice(&a.to_le_bytes());
        self.0.extend_from_slice(&b.to_le_bytes());
        self
    }
    fn free(mut self, addr: u64) -> Cmd {
        self = self.word(BC_FREE_BUFFER);
        self.0.extend_from_slice(&addr.to_le_bytes());
        self
    }
    fn death(mut self, cmd: u32, handle: u32, cookie: u64) -> Cmd {
        self = self.word(cmd);
        self.0.extend_from_slice(&handle.to_le_bytes());
        self.0.extend_from_slice(&cookie.to_le_bytes());
        self
    }
    fn txn(mut self, cmd: u32, tr: &TxnData) -> Cmd {
        self = self.word(cmd);
        self.0.extend_from_slice(&tr.encode());
        self
    }
}

fn call_txn(handle: u32, code: u32, flags: u32) -> TxnData {
    TxnData { target: u64::from(handle), code, flags, buffer: DATA, ..TxnData::default() }
}

impl Peer {
    /// Write `cmds`, read without blocking, return the ioctl result and what came.
    fn rw(&self, cmds: Cmd) -> (i64, Vec<Br>) {
        self.rw_as(&self.th, cmds)
    }

    fn rw_as(&self, th: &Th, cmds: Cmd) -> (i64, Vec<Br>) {
        self.rw_with(th, th, cmds)
    }

    /// `rw_as` with the driver's calls into the guest going through `caller`.
    fn rw_with(&self, th: &Th, caller: &dyn Caller, cmds: Cmd) -> (i64, Vec<Br>) {
        th.mem.set(CMDS, &cmds.0);
        let mut bwr = [0u8; SIZE_BWR];
        bwr[0..8].copy_from_slice(&(cmds.0.len() as u64).to_le_bytes());
        bwr[16..24].copy_from_slice(&CMDS.to_le_bytes());
        bwr[24..32].copy_from_slice(&512u64.to_le_bytes());
        bwr[40..48].copy_from_slice(&READ.to_le_bytes());
        th.mem.set(WORK, &bwr);
        let r = self.driver.ioctl(self.proc, caller, BINDER_WRITE_READ, WORK, true).ret;
        th.mem.get(WORK, &mut bwr);
        let mut out = vec![0u8; u64_at(&bwr, 32) as usize];
        th.mem.get(READ, &mut out);
        (r, decode(&out))
    }

    fn area_u32(&self, addr: u64) -> u32 {
        u32_at(&self.area.lock().unwrap(), (addr - AREA_BASE) as usize)
    }

    fn area_u64(&self, addr: u64) -> u64 {
        u64_at(&self.area.lock().unwrap(), (addr - AREA_BASE) as usize)
    }

    fn read(&self) -> Vec<Br> {
        let (r, brs) = self.rw(Cmd::new());
        assert!(r == 0 || r == EAGAIN, "read: {r}");
        brs
    }

    fn enter(&self) {
        self.rw(Cmd::new().word(BC_ENTER_LOOPER));
    }

    /// Discard what a thread's first call brings, a bare BR_NOOP.
    fn settle(&self) {
        let _ = self.driver.ioctl(self.proc, &self.th, BINDER_VERSION, WORK, true);
    }

    fn settle_as(&self, th: &Th) {
        let _ = self.driver.ioctl(self.proc, th, BINDER_VERSION, WORK, true);
    }

    fn manager(&self) {
        assert_eq!(self.driver.ioctl(self.proc, &self.th, BINDER_SET_CONTEXT_MGR, 0, true).ret, 0);
    }

    fn ioctl_word(&self, cmd: u32, value: u32) -> i64 {
        self.th.mem.set(WORK, &value.to_le_bytes());
        self.driver.ioctl(self.proc, &self.th, cmd, WORK, true).ret
    }

    fn ext_error(&self) -> (u32, u32, i32) {
        self.th.mem.set(WORK, &[0; 12]);
        assert_eq!(self.driver.ioctl(self.proc, &self.th, BINDER_GET_EXTENDED_ERROR, WORK, true).ret, 0);
        let mut b = [0u8; 12];
        self.th.mem.get(WORK, &mut b);
        (u32_at(&b, 0), u32_at(&b, 4), u32_at(&b, 8) as i32)
    }

    /// Store a flat object in the data area and name it with one offset.
    fn with_object(&self, tr: &mut TxnData, ty: u32, binder: u64, cookie: u64) {
        let mut flat = [0u8; SIZE_FLAT];
        flat[0..4].copy_from_slice(&ty.to_le_bytes());
        flat[8..16].copy_from_slice(&binder.to_le_bytes());
        flat[16..24].copy_from_slice(&cookie.to_le_bytes());
        self.th.mem.set(DATA, &flat);
        self.th.mem.set(DATA + 128, &0u64.to_le_bytes());
        tr.data_size = SIZE_FLAT as u64;
        tr.offsets_size = 8;
        tr.offsets = DATA + 128;
    }
}

fn decode(mut b: &[u8]) -> Vec<Br> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let cmd = u32_at(b, 0);
        b = &b[4..];
        let ptr = |b: &[u8]| u64_at(b, 0);
        let (br, used) = match cmd {
            BR_NOOP => (Br::Noop, 0),
            BR_SPAWN_LOOPER => (Br::Spawn, 0),
            BR_TRANSACTION_COMPLETE => (Br::Complete, 0),
            BR_ONEWAY_SPAM_SUSPECT => (Br::SpamSuspect, 0),
            BR_FAILED_REPLY => (Br::Failed, 0),
            BR_DEAD_REPLY => (Br::Dead, 0),
            BR_TRANSACTION => (Br::Transaction(TxnData::decode(b)), SIZE_TXN),
            BR_REPLY => (Br::Reply(TxnData::decode(b)), SIZE_TXN),
            BR_INCREFS => (Br::Increfs(ptr(b)), 16),
            BR_ACQUIRE => (Br::Acquire(ptr(b)), 16),
            BR_RELEASE => (Br::Release(ptr(b)), 16),
            BR_DECREFS => (Br::Decrefs(ptr(b)), 16),
            BR_DEAD_BINDER => (Br::DeadBinder(ptr(b)), 8),
            BR_CLEAR_DEATH_NOTIFICATION_DONE => (Br::ClearDone(ptr(b)), 8),
            other => panic!("BR {other:#x}"),
        };
        out.push(br);
        b = &b[used..];
    }
    out
}

fn is_txn(br: &Br, code: u32) -> bool {
    matches!(br, Br::Transaction(t) if t.code == code)
}

fn device() -> (Arc<Driver>, usize) {
    let driver = Driver::new();
    let device = driver.add_device();
    (driver, device)
}

/// A manager and a client on a fresh device, past their first calls.
fn pair() -> (Peer, Peer) {
    let (driver, dev) = device();
    let server = open(&driver, dev, 100, 1000);
    server.manager();
    server.enter();
    server.settle();
    let client = open(&driver, dev, 200, 2000);
    client.enter();
    client.settle();
    (server, client)
}

#[test]
fn version_and_unknown_ioctl() {
    let (driver, dev) = device();
    let p = open(&driver, dev, 1, 0);
    assert_eq!(driver.ioctl(p.proc, &p.th, BINDER_VERSION, WORK, true).ret, 0);
    let mut word = [0u8; 4];
    p.th.mem.get(WORK, &mut word);
    assert_eq!(i32::from_le_bytes(word), CURRENT_PROTOCOL_VERSION);
    assert_eq!(driver.ioctl(p.proc, &p.th, 0x1234, WORK, true).ret, EINVAL);
}

#[test]
fn one_manager_per_device_and_uid() {
    let (driver, dev) = device();
    let first = open(&driver, dev, 1, 1000);
    first.manager();
    let other = open(&driver, dev, 2, 1000);
    assert_eq!(driver.ioctl(other.proc, &other.th, BINDER_SET_CONTEXT_MGR, 0, true).ret, EBUSY);
    driver.release(first.proc);
    let stranger = open(&driver, dev, 3, 2000);
    assert_eq!(driver.ioctl(stranger.proc, &stranger.th, BINDER_SET_CONTEXT_MGR, 0, true).ret, EPERM);
    assert_eq!(driver.ioctl(other.proc, &other.th, BINDER_SET_CONTEXT_MGR, 0, true).ret, 0);
}

#[test]
fn second_mapping_and_writable_mapping_are_refused() {
    let (driver, dev) = device();
    let p = open(&driver, dev, 1, 0);
    assert_eq!(driver.check_mmap(p.proc, &p.th, 4096, 1), Err(-16));
    let q = thread(1, 1, 0);
    let fresh = driver.open(dev, &q, Arc::new(Fixed(0)), b"");
    assert_eq!(driver.check_mmap(fresh, &q, 4096, 3), Err(EPERM));
    assert_eq!(driver.check_mmap(fresh, &q, 1 << 30, 1), Ok(MAX_AREA));
    let stranger = thread(9, 9, 0);
    assert_eq!(driver.check_mmap(fresh, &stranger, 4096, 1), Err(EINVAL));
}

#[test]
fn a_call_and_its_reply() {
    let (server, client) = pair();
    let (r, brs) = client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 7, 0x10)));
    // The completion waits for the reply, and nothing else is there to read.
    assert_eq!((r, brs), (EAGAIN, vec![]));
    let brs = server.read();
    assert!(is_txn(&brs[1], 7), "{brs:?}");
    let Br::Transaction(t) = &brs[1] else { unreachable!() };
    assert_eq!((t.sender_pid, t.sender_euid), (200, 2000));
    let (_, brs) = server.rw(Cmd::new().free(t.buffer).txn(BC_REPLY, &call_txn(0, 0, 0)));
    assert_eq!(brs[1], Br::Complete);
    let brs = client.read();
    assert_eq!(brs[1], Br::Complete);
    let Br::Reply(reply) = &brs[2] else { panic!("{brs:?}") };
    assert_eq!(reply.sender_pid, 0);
    assert_eq!(reply.sender_euid, 1000);
}

fn sm_send(client: &Peer, handle: u32, code: u32, name: &str, flags: u32) {
    let data = crate::smwatch::request(name);
    client.th.mem.set(DATA, &data);
    let mut tr = call_txn(handle, code, flags);
    tr.data_size = data.len() as u64;
    let (ret, brs) = client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    assert!(ret == 0 || ret == EAGAIN, "{ret}: {brs:?}");
    assert!(!brs.iter().any(|br| matches!(br, Br::Failed | Br::Dead)), "{brs:?}");
}

fn sm_reply(server: &Peer, client: &Peer, status: &[u8], object: bool) -> TxnData {
    let incoming = server.read();
    let request = incoming.iter().find_map(|br| match br {
        Br::Transaction(t) => Some(t),
        _ => None,
    }).expect("manager received request");
    let mut data = status.to_vec();
    let mut reply = call_txn(0, 0, 0);
    if object {
        let at = data.len();
        let mut flat = [0u8; SIZE_FLAT];
        flat[..4].copy_from_slice(&BINDER_TYPE_BINDER.to_le_bytes());
        flat[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
        data.extend_from_slice(&flat);
        server.th.mem.set(DATA + 256, &(at as u64).to_le_bytes());
        reply.offsets = DATA + 256;
        reply.offsets_size = 8;
    }
    server.th.mem.set(DATA, &data);
    reply.data_size = data.len() as u64;
    let (ret, brs) = server.rw(Cmd::new().free(request.buffer).txn(BC_REPLY, &reply));
    assert_eq!(ret, 0, "{brs:?}");
    assert!(brs.contains(&Br::Complete), "{brs:?}");
    let received = client.read();
    received.into_iter().find_map(|br| match br {
        Br::Reply(t) => Some(t),
        _ => None,
    }).expect("caller received reply")
}

#[test]
fn sm_watch_completed_manager_calls() {
    for (code, name, object, status, op) in [
        (2, "netd", true, 0i32, "checkService"),
        (2, "netd", false, 0, "checkService"),
        (1, "odd", true, 0, "getService"),
        (3, "activity", false, 0, "addService"),
        (3, "activity", true, 0, "addService"),
        (1, "missing", false, -7, "getService"),
    ] {
        let (server, client) = pair();
        server.driver.watch_manager(true);
        sm_send(&client, 0, code, name, 0);
        assert!(server.driver.take_manager_events().is_empty(), "no reply yet");
        let reply = sm_reply(&server, &client, &status.to_le_bytes(), object);
        assert_eq!(reply.offsets_size > 0, object);
        assert_eq!(server.driver.take_manager_events(), vec![ManagerEvent {
            op, name: name.to_owned(), pid: client.th.pid, status, object: object && code != 3,
        }]);
        assert!(server.driver.take_manager_events().is_empty(), "drained");
    }
}

#[test]
fn sm_watch_disabled_or_unrecognized_calls() {
    for (watch, code, truncated_reply) in [(false, 2, false), (true, 4, false), (true, 2, true)] {
        let (server, client) = pair();
        server.driver.watch_manager(watch);
        sm_send(&client, 0, code, "netd", 0);
        let status = [0; 4];
        sm_reply(&server, &client, &status[..if truncated_reply { 3 } else { 4 }], false);
        assert!(server.driver.take_manager_events().is_empty());
    }
    let (server, client) = pair();
    server.driver.watch_manager(true);
    sm_send(&client, 0, 2, "netd", 0);
    server.driver.watch_manager(false);
    sm_reply(&server, &client, &[0; 4], true);
    assert!(server.driver.take_manager_events().is_empty());
}

#[test]
fn sm_watch_ignores_non_manager_nodes() {
    let (manager, client) = pair();
    manager.driver.watch_manager(true);
    // Export an ordinary client-owned node to the manager as handle 1.
    let mut export = call_txn(0, 99, 0);
    client.with_object(&mut export, BINDER_TYPE_BINDER, 0x10, 0x11);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &export));
    manager.read();
    manager.rw(Cmd::new().u32(BC_ACQUIRE, 1).txn(BC_REPLY, &call_txn(0, 0, 0)));
    client.read();
    sm_send(&manager, 1, 2, "netd", 0);
    sm_reply(&client, &manager, &[0; 4], false);
    assert!(manager.driver.take_manager_events().is_empty());
}

#[test]
fn sm_watch_ignores_oneway_and_failed_transactions() {
    let (server, client) = pair();
    server.driver.watch_manager(true);
    sm_send(&client, 0, 2, "netd", TF_ONE_WAY);
    assert!(server.read().iter().any(|br| is_txn(br, 2)));
    assert!(server.driver.take_manager_events().is_empty());

    let (server, client) = pair();
    server.driver.watch_manager(true);
    sm_send(&client, 0, 2, "netd", 0);
    server.read();
    server.driver.release(server.proc);
    assert!(client.read().contains(&Br::Dead));
    assert!(client.driver.take_manager_events().is_empty());

    let (server, client) = pair();
    server.driver.watch_manager(true);
    sm_send(&client, 0, 2, "netd", 0);
    server.read();
    let mut bad_reply = call_txn(0, 0, 0);
    bad_reply.buffer = u64::MAX;
    bad_reply.data_size = 4;
    server.rw(Cmd::new().txn(BC_REPLY, &bad_reply));
    assert!(client.read().contains(&Br::Failed));
    assert!(client.driver.take_manager_events().is_empty());
}

#[test]
fn sm_watch_queue_keeps_latest_4096() {
    let (server, client) = pair();
    server.driver.watch_manager(true);
    for status in 0i32..4098 {
        sm_send(&client, 0, 2, "netd", 0);
        let reply = sm_reply(&server, &client, &status.to_le_bytes(), false);
        client.rw(Cmd::new().free(reply.buffer));
    }
    let events = server.driver.take_manager_events();
    assert_eq!(events.len(), 4096);
    assert!(events.iter().zip(2..4098).all(|(event, status)| event.status == status));
    assert!(server.driver.take_manager_events().is_empty());
}

#[test]
fn a_reply_without_a_call_fails_and_says_why() {
    let (_server, client) = pair();
    let (_, brs) = client.rw(Cmd::new().txn(BC_REPLY, &call_txn(0, 0, 0)));
    assert_eq!(brs, vec![Br::Noop, Br::Failed]);
    let (id, command, param) = client.ext_error();
    assert_ne!(id, 0);
    assert_eq!((command, param), (BR_FAILED_REPLY, -71));
    assert_eq!(client.ext_error(), (0, BR_OK, 0));
}

#[test]
fn commands_after_a_failure_are_not_taken() {
    let (_server, client) = pair();
    let cmds = Cmd::new().txn(BC_TRANSACTION, &call_txn(77, 1, 0)).word(BC_ENTER_LOOPER);
    let first = 4 + SIZE_TXN as u64;
    client.th.mem.set(CMDS, &cmds.0);
    let (_, brs) = client.rw(cmds);
    assert_eq!(brs, vec![Br::Noop, Br::Failed]);
    let mut bwr = [0u8; SIZE_BWR];
    client.th.mem.get(WORK, &mut bwr);
    assert_eq!(u64_at(&bwr, 8), first);
}

#[test]
fn oneway_runs_one_at_a_time_per_node() {
    let (server, client) = pair();
    let (_, brs) = client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, TF_ONE_WAY)));
    assert_eq!(brs, vec![Br::Noop, Br::Complete]);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 2, TF_ONE_WAY)));
    let brs = server.read();
    let Br::Transaction(first) = &brs[1] else { panic!("{brs:?}") };
    assert_eq!((first.code, first.sender_pid), (1, 0));
    assert_eq!(server.read(), vec![]);
    let (_, brs) = server.rw(Cmd::new().free(first.buffer));
    assert!(is_txn(&brs[1], 2), "{brs:?}");
}

#[test]
fn a_nested_call_goes_to_the_thread_that_waits() {
    let (server, client) = pair();
    let looper = thread(200, 201, 2000);
    client.rw_as(&looper, Cmd::new().word(BC_ENTER_LOOPER));
    let mut tr = call_txn(0, 1, 0);
    client.with_object(&mut tr, BINDER_TYPE_BINDER, 0x10, 0x11);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    server.read();
    server.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(1, 2, 0)));
    let (_, idle) = client.rw_as(&looper, Cmd::new());
    assert!(!idle.iter().any(|br| is_txn(br, 2)), "{idle:?}");
    let brs = client.read();
    assert!(brs.iter().any(|br| is_txn(br, 2)), "{brs:?}");
}

#[test]
fn objects_become_handles_and_counts_reach_the_owner() {
    let (cm, client) = pair();
    let mut tr = call_txn(0, 1, 0);
    client.with_object(&mut tr, BINDER_TYPE_BINDER, 0x10, 0x11);
    let (_, brs) = client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    assert!(brs.is_empty() || brs[0] == Br::Noop, "{brs:?}");
    let brs = cm.read();
    let Br::Transaction(t) = &brs[1] else { panic!("{brs:?}") };
    assert_eq!(t.data_size, SIZE_FLAT as u64);
    cm.rw(Cmd::new().u32(BC_ACQUIRE, 1).u32(BC_INCREFS, 1).free(t.buffer).txn(BC_REPLY, &call_txn(0, 0, 0)));
    let brs = client.read();
    assert!(brs.contains(&Br::Increfs(0x10)), "{brs:?}");
    assert!(brs.contains(&Br::Acquire(0x10)), "{brs:?}");
    client.rw(Cmd::new().ptr(BC_INCREFS_DONE, 0x10, 0x11).ptr(BC_ACQUIRE_DONE, 0x10, 0x11));
    cm.rw(Cmd::new().u32(BC_RELEASE, 1).u32(BC_DECREFS, 1));
    let brs = client.read();
    assert_eq!(&brs[brs.len() - 2..], &[Br::Release(0x10), Br::Decrefs(0x10)], "{brs:?}");
}

#[test]
fn death_reaches_those_who_asked_and_old_handles_are_refused() {
    let (cm, client) = pair();
    let mut tr = call_txn(0, 1, 0);
    client.with_object(&mut tr, BINDER_TYPE_BINDER, 0x10, 0x11);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    let brs = cm.read();
    let Br::Transaction(t) = &brs[1] else { panic!("{brs:?}") };
    cm.rw(Cmd::new()
        .u32(BC_ACQUIRE, 1)
        .death(BC_REQUEST_DEATH_NOTIFICATION, 1, 0x77)
        .free(t.buffer)
        .txn(BC_REPLY, &call_txn(0, 0, 0)));
    cm.driver.release(client.proc);
    let brs = cm.read();
    assert!(brs.contains(&Br::DeadBinder(0x77)), "{brs:?}");
    let (_, brs) = cm.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(1, 2, 0)));
    assert!(brs.contains(&Br::Dead), "{brs:?}");
}

#[test]
fn a_caller_learns_its_server_died_with_the_call_in_hand() {
    let (server, client) = pair();
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, 0)));
    server.read();
    client.driver.release(server.proc);
    let brs = client.read();
    assert!(brs.contains(&Br::Dead), "{brs:?}");
}

#[test]
fn a_server_replying_to_a_dead_caller_does_not_break() {
    let (server, client) = pair();
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, 0)));
    server.read();
    server.driver.release(client.proc);
    let (r, brs) = server.rw(Cmd::new().txn(BC_REPLY, &call_txn(0, 0, 0)));
    assert!(r == 0 || r == EAGAIN);
    assert!(!brs.is_empty());
}

#[test]
fn a_blocked_read_ends_with_eintr_on_a_signal() {
    let (driver, dev) = device();
    let p = open(&driver, dev, 1, 0);
    p.settle();
    p.th.mem.set(WORK, &{
        let mut bwr = [0u8; SIZE_BWR];
        bwr[24..32].copy_from_slice(&64u64.to_le_bytes());
        bwr[40..48].copy_from_slice(&READ.to_le_bytes());
        bwr
    });
    let r = driver.ioctl(p.proc, &p.th, BINDER_WRITE_READ, WORK, false).ret;
    assert_eq!(r, EINTR);
    let mut bwr = [0u8; SIZE_BWR];
    p.th.mem.get(WORK, &mut bwr);
    assert_eq!(u64_at(&bwr, 32), 0);
}

#[test]
fn work_for_nobody_raises_the_level_and_taking_it_lowers() {
    let (server, client) = pair();
    let before = server.level.0.load(Ordering::Relaxed);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, TF_ONE_WAY)));
    assert!(server.level.0.load(Ordering::Relaxed) > before);
    let last = server.driver.ioctl(server.proc, &server.th, BINDER_VERSION, WORK, true);
    assert!(!last.lower);
    server.read();
    let last = server.driver.ioctl(server.proc, &server.th, BINDER_VERSION, WORK, true);
    assert!(last.lower);
}

/// M3-04: an ioctl found nothing to poll for, then work came before its caller took the
/// level down. That work's raise found the level still up; `relevel` after the lower
/// raises it again, and does nothing when there is still nothing to poll for.
#[test]
fn relevel_after_a_lower_raises_for_work_that_came_in_between() {
    let (server, client) = pair();
    server.read();
    let idle = server.driver.ioctl(server.proc, &server.th, BINDER_VERSION, WORK, true);
    assert!(idle.lower);
    let before = server.level.0.load(Ordering::Relaxed);
    server.driver.relevel(server.proc);
    assert_eq!(server.level.0.load(Ordering::Relaxed), before, "nothing to poll for: no raise");
    // Work arrives in the gap; the caller lowers afterwards (the raise it got is lost).
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, TF_ONE_WAY)));
    let raised = server.level.0.load(Ordering::Relaxed);
    server.driver.relevel(server.proc);
    assert!(server.level.0.load(Ordering::Relaxed) > raised, "pending work: raised again");
    server.read();
    let after = server.level.0.load(Ordering::Relaxed);
    server.driver.relevel(server.proc);
    assert_eq!(server.level.0.load(Ordering::Relaxed), after);
}

#[test]
fn the_pool_asks_for_threads_until_it_has_them() {
    let (server, client) = pair();
    assert_eq!(server.ioctl_word(BINDER_SET_MAX_THREADS, 1), 0);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, TF_ONE_WAY)));
    let brs = server.read();
    assert_eq!(brs[0], Br::Spawn);
    let Br::Transaction(first) = &brs[1] else { panic!("{brs:?}") };
    // Asked once. Until a thread registers it does not ask again.
    let (_, brs) = server.rw(Cmd::new().free(first.buffer));
    assert_eq!(brs, vec![]);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 2, TF_ONE_WAY)));
    let brs = server.read();
    assert_eq!(brs[0], Br::Noop);
    let Br::Transaction(second) = &brs[1] else { panic!("{brs:?}") };
    let other = thread(100, 101, 1000);
    server.rw_as(&other, Cmd::new().word(BC_REGISTER_LOOPER));
    // The pool is full now.
    let (_, brs) = server.rw(Cmd::new().free(second.buffer));
    assert_eq!(brs, vec![]);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 3, TF_ONE_WAY)));
    assert_eq!(server.read()[0], Br::Noop);
}

#[test]
fn a_thread_outside_the_pool_does_not_take_process_work() {
    let (server, client) = pair();
    let outsider = thread(100, 111, 1000);
    server.settle_as(&outsider);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, TF_ONE_WAY)));
    let (r, brs) = server.rw_as(&outsider, Cmd::new());
    assert_eq!((r, brs), (EAGAIN, vec![]));
    assert!(is_txn(&server.read()[1], 1));
}

#[test]
fn a_full_oneway_budget_is_reported_as_spam_once() {
    let (_server, client) = pair();
    assert_eq!(client.ioctl_word(BINDER_ENABLE_ONEWAY_SPAM_DETECTION, 1), 0);
    let mut seen = 0;
    for _ in 0..400 {
        let (_, brs) = client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 1, TF_ONE_WAY)));
        seen += brs.iter().filter(|b| **b == Br::SpamSuspect).count();
    }
    assert!(seen <= 1, "{seen}");
}

fn fd_object(tr: &mut TxnData, peer: &Peer, fd: u64) {
    peer.with_object(tr, BINDER_TYPE_FD, fd, 0x1234);
}

/// A manager that takes fds, as `BINDER_SET_CONTEXT_MGR` alone does not.
fn fd_pair() -> (Peer, Peer) {
    let (driver, dev) = device();
    let server = open(&driver, dev, 100, 1000);
    let mut flat = [0u8; SIZE_FLAT];
    flat[4..8].copy_from_slice(&FLAT_BINDER_FLAG_ACCEPTS_FDS.to_le_bytes());
    server.th.mem.set(WORK, &flat);
    assert_eq!(driver.ioctl(server.proc, &server.th, BINDER_SET_CONTEXT_MGR_EXT, WORK, true).ret, 0);
    server.enter();
    server.settle();
    let client = open(&driver, dev, 200, 2000);
    client.enter();
    client.settle();
    (server, client)
}

#[test]
fn an_fd_object_reaches_the_receiver_when_it_reads() {
    let (server, client) = fd_pair();
    let mut tr = call_txn(0, 1, TF_ONE_WAY | TF_ACCEPT_FDS);
    fd_object(&mut tr, &client, 7);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    assert_eq!(client.th.files.load(Ordering::Relaxed), 1, "the transaction holds it");
    let brs = server.read();
    let Br::Transaction(t) = &brs[1] else { panic!("{brs:?}") };
    assert_eq!(server.area_u32(t.buffer + 8), 100, "the fd the receiver was given");
    let cookie = server.area_u64(t.buffer + 16);
    assert_eq!(cookie, 0x1234);
    assert_eq!(client.th.files.load(Ordering::Relaxed), 0, "and now the receiver does");
    assert_eq!(server.th.installed.load(Ordering::Relaxed), 1);
}

#[test]
fn a_bad_fd_fails_and_takes_back_what_came_before() {
    let (server, client) = fd_pair();
    let mut tr = call_txn(0, 1, TF_ONE_WAY | TF_ACCEPT_FDS);
    let mut objs = Vec::new();
    for (ty, value) in [(BINDER_TYPE_FD, 7u64), (BINDER_TYPE_BINDER, 0x5000), (BINDER_TYPE_FD, 9999)] {
        let mut flat = [0u8; SIZE_FLAT];
        flat[0..4].copy_from_slice(&ty.to_le_bytes());
        flat[8..16].copy_from_slice(&value.to_le_bytes());
        objs.extend_from_slice(&flat);
    }
    client.th.mem.set(DATA, &objs);
    let offsets: Vec<u8> = [0u64, 24, 48].iter().flat_map(|o| o.to_le_bytes()).collect();
    client.th.mem.set(DATA + 128, &offsets);
    tr.data_size = objs.len() as u64;
    tr.offsets_size = offsets.len() as u64;
    tr.offsets = DATA + 128;
    let (_, brs) = client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    assert!(brs.contains(&Br::Failed), "{brs:?}");
    assert_eq!(client.ext_error().2, -9);
    assert_eq!(client.th.files.load(Ordering::Relaxed), 0);
    assert_eq!(server.read(), vec![]);
    assert_eq!(client.read(), vec![]);
}

#[test]
fn a_node_that_refuses_fds_never_sees_the_transaction() {
    let (server, client) = pair();
    let mut tr = call_txn(0, 1, TF_ONE_WAY | TF_ACCEPT_FDS);
    fd_object(&mut tr, &client, 7);
    let (_, brs) = client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    assert!(brs.contains(&Br::Failed), "{brs:?}");
    assert_eq!(client.ext_error().2, EPERM as i32);
    assert_eq!(client.th.files.load(Ordering::Relaxed), 0);
    assert_eq!(server.read(), vec![]);
}

#[test]
fn no_room_for_the_fd_fails_the_caller_and_the_receiver_never_hears() {
    let (server, client) = fd_pair();
    server.th.room.store(false, Ordering::Relaxed);
    let mut tr = call_txn(0, 1, TF_ACCEPT_FDS);
    fd_object(&mut tr, &client, 7);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    assert_eq!(server.read(), vec![]);
    assert!(client.read().contains(&Br::Failed));
    assert_eq!(client.th.files.load(Ordering::Relaxed), 0);
    server.th.room.store(true, Ordering::Relaxed);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 2, TF_ONE_WAY)));
    assert!(is_txn(&server.read()[1], 2), "the area is whole again");
}

#[test]
fn a_oneway_with_no_room_lets_the_next_one_through() {
    let (server, client) = fd_pair();
    server.th.room.store(false, Ordering::Relaxed);
    let mut tr = call_txn(0, 1, TF_ONE_WAY | TF_ACCEPT_FDS);
    fd_object(&mut tr, &client, 7);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    client.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 2, TF_ONE_WAY)));
    let brs = server.read();
    assert!(is_txn(&brs[1], 2), "{brs:?}");
}

/// Root buffer with a pointer to a child holding two fds, as libhwbinder lays them out.
fn fd_array(client: &Peer, tr: &mut TxnData, second_fd: u32) {
    const ROOT: u64 = 0x6000;
    const KID: u64 = 0x6100;
    client.th.mem.set(ROOT, &[0u8; 16]);
    let mut kid = 0x2222u64.to_le_bytes().to_vec();
    kid.extend_from_slice(&7u32.to_le_bytes());
    kid.extend_from_slice(&second_fd.to_le_bytes());
    client.th.mem.set(KID, &kid);
    let mut data = vec![0u8; 8];
    let mut put = |words: [u64; 4], ty: u32, flags: u32, n: usize| {
        data.extend_from_slice(&ty.to_le_bytes());
        data.extend_from_slice(&flags.to_le_bytes());
        for w in &words[..n] {
            data.extend_from_slice(&w.to_le_bytes());
        }
    };
    put([ROOT, 16, 0, 0], BINDER_TYPE_PTR, 0, 4);
    put([KID, 16, 0, 8], BINDER_TYPE_PTR, BINDER_BUFFER_FLAG_HAS_PARENT, 4);
    put([2, 1, 8, 0], BINDER_TYPE_FDA, 0, 3);
    client.th.mem.set(DATA, &data);
    let offsets: Vec<u8> = [8u64, 48, 88].iter().flat_map(|o| o.to_le_bytes()).collect();
    client.th.mem.set(DATA + 128, &offsets);
    tr.data_size = data.len() as u64;
    tr.offsets_size = offsets.len() as u64;
    tr.offsets = DATA + 128;
}

fn sg_txn(cmds: Cmd, tr: &TxnData, extra: u64) -> Cmd {
    let mut cmds = cmds.word(BC_TRANSACTION_SG);
    cmds.0.extend_from_slice(&tr.encode());
    cmds.0.extend_from_slice(&extra.to_le_bytes());
    cmds
}

#[test]
fn an_fd_array_lands_in_the_copied_buffer_and_closes_with_it() {
    let (server, client) = fd_pair();
    let mut tr = call_txn(0, 1, TF_ONE_WAY | TF_ACCEPT_FDS);
    fd_array(&client, &mut tr, 8);
    client.rw(sg_txn(Cmd::new(), &tr, 32));
    let brs = server.read();
    let Br::Transaction(t) = &brs[1] else { panic!("{brs:?}") };
    let root = server.area_u64(t.buffer + 8 + 8);
    let kid = server.area_u64(t.buffer + 48 + 8);
    assert_eq!(kid, root + 16);
    assert!(root > t.offsets, "buffers sit after the offsets");
    assert_eq!(server.area_u64(root + 8), kid, "the parent's pointer is fixed");
    assert_eq!(server.area_u32(kid + 8), 100);
    assert_eq!(server.area_u32(kid + 12), 101);
    server.rw(Cmd::new().free(t.buffer));
    assert_eq!(*server.th.closed.lock().unwrap(), vec![100, 101]);
}

#[test]
fn a_flat_fd_stays_open_after_its_buffer_is_freed() {
    let (server, client) = fd_pair();
    let mut tr = call_txn(0, 1, TF_ONE_WAY | TF_ACCEPT_FDS);
    fd_object(&mut tr, &client, 7);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    let brs = server.read();
    let Br::Transaction(t) = &brs[1] else { panic!("{brs:?}") };
    server.rw(Cmd::new().free(t.buffer));
    assert!(server.th.closed.lock().unwrap().is_empty());
}

#[test]
fn a_bad_fd_in_an_array_drops_the_ones_before_it() {
    let (server, client) = fd_pair();
    let mut tr = call_txn(0, 1, TF_ONE_WAY | TF_ACCEPT_FDS);
    fd_array(&client, &mut tr, 9999);
    let (_, brs) = client.rw(sg_txn(Cmd::new(), &tr, 32));
    assert!(brs.contains(&Br::Failed), "{brs:?}");
    assert_eq!(client.ext_error().2, -9);
    assert_eq!(client.th.files.load(Ordering::Relaxed), 0);
    assert_eq!(server.read(), vec![]);
}

#[test]
fn a_page_is_the_smallest_area() {
    let (driver, dev) = device();
    let th = thread(1, 1, 0);
    let p = driver.open(dev, &th, Arc::new(Fixed(0)), b"x");
    assert_eq!(driver.check_mmap(p, &th, 1, 1), Ok(4096));
    assert_eq!(driver.check_mmap(p, &th, 4097, 1), Ok(8192));
    assert_eq!(driver.check_mmap(p, &th, 8 * 1024 * 1024, 1), Ok(MAX_AREA));
}

/// M3-03: the owner frees a oneway's buffer after the last handle to the node went. The
/// node stays until that free, the free goes through, and the owner can hand the same
/// object out again afterwards. M4-04: the oneway holds its target strong until that free
/// (the kernel's binder_get_node_refs_for_txn), so BR_RELEASE/BR_DECREFS come after it.
#[test]
fn a_oneway_buffer_freed_after_the_last_handle_went() {
    let (cm, client) = pair();
    let mut tr = call_txn(0, 1, 0);
    client.with_object(&mut tr, BINDER_TYPE_BINDER, 0x10, 0x11);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    let brs = cm.read();
    let Br::Transaction(t) = &brs[1] else { panic!("{brs:?}") };
    cm.rw(Cmd::new().u32(BC_ACQUIRE, 1).u32(BC_INCREFS, 1).free(t.buffer).txn(BC_REPLY, &call_txn(0, 0, 0)));
    client.read();
    client.rw(Cmd::new().ptr(BC_INCREFS_DONE, 0x10, 0x11).ptr(BC_ACQUIRE_DONE, 0x10, 0x11));
    cm.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(1, 7, TF_ONE_WAY)));
    let brs = client.read();
    let Some(Br::Transaction(one)) = brs.iter().find(|br| is_txn(br, 7)) else { panic!("{brs:?}") };
    let buffer = one.buffer;
    cm.rw(Cmd::new().u32(BC_RELEASE, 1).u32(BC_DECREFS, 1));
    let brs = client.read();
    assert!(!brs.iter().any(|br| matches!(br, Br::Release(_) | Br::Decrefs(_))), "{brs:?}");
    // Before M3-03 this free panicked the driver: retire looked the node up by expect.
    let (_, mut brs) = client.rw(Cmd::new().free(buffer));
    brs.extend(client.read());
    assert_eq!(&brs[brs.len() - 2..], &[Br::Release(0x10), Br::Decrefs(0x10)], "{brs:?}");
    // The node is gone with its buffer: the object goes out again as a new node.
    let mut again = call_txn(0, 2, 0);
    client.with_object(&mut again, BINDER_TYPE_BINDER, 0x10, 0x11);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &again));
    let brs = cm.read();
    assert!(brs.iter().any(|br| is_txn(br, 2)), "{brs:?}");
}

/// M4-04: a caller drops its handle right behind a call to the node (system_suspend's
/// IWakeLock: audioserver's last call, then its last reference). The owner must not
/// read BR_RELEASE/BR_DECREFS while that call is still in its hands: a binder thread
/// would attemptIncStrong on an object another thread had already deleted ("Scudo
/// ERROR: invalid chunk state when deallocating" in IPCThreadState::executeCommand).
/// They come once the owner frees the call's buffer.
#[test]
fn a_call_holds_its_target_until_its_buffer_is_freed() {
    let (cm, client) = pair();
    let looper = thread(200, 201, 2000);
    client.rw_as(&looper, Cmd::new().word(BC_ENTER_LOOPER));
    let mut tr = call_txn(0, 1, 0);
    client.with_object(&mut tr, BINDER_TYPE_BINDER, 0x10, 0x11);
    client.rw(Cmd::new().txn(BC_TRANSACTION, &tr));
    let brs = cm.read();
    let Br::Transaction(t) = &brs[1] else { panic!("{brs:?}") };
    cm.rw(Cmd::new().u32(BC_ACQUIRE, 1).u32(BC_INCREFS, 1).free(t.buffer).txn(BC_REPLY, &call_txn(0, 0, 0)));
    client.read();
    client.rw(Cmd::new().ptr(BC_INCREFS_DONE, 0x10, 0x11).ptr(BC_ACQUIRE_DONE, 0x10, 0x11));
    // The call, then the caller's last reference, in one write.
    cm.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(1, 8, 0)).u32(BC_RELEASE, 1).u32(BC_DECREFS, 1));
    let brs = client.read();
    let Some(Br::Transaction(call)) = brs.iter().find(|br| is_txn(br, 8)) else { panic!("{brs:?}") };
    assert!(!brs.iter().any(|br| matches!(br, Br::Release(_) | Br::Decrefs(_))), "{brs:?}");
    // Another of the owner's pool threads reads meanwhile: it must not hear the release.
    let (_, other) = client.rw_as(&looper, Cmd::new());
    assert!(!other.iter().any(|br| matches!(br, Br::Release(_) | Br::Decrefs(_))), "{other:?}");
    let buffer = call.buffer;
    let (_, mut brs) = client.rw(Cmd::new().free(buffer).txn(BC_REPLY, &call_txn(0, 0, 0)));
    brs.extend(client.read());
    brs.extend(client.rw_as(&looper, Cmd::new()).1);
    let release = brs.iter().position(|br| *br == Br::Release(0x10)).unwrap_or_else(|| panic!("{brs:?}"));
    assert_eq!(brs.get(release + 1), Some(&Br::Decrefs(0x10)), "{brs:?}");
    assert!(cm.read().iter().any(|br| matches!(br, Br::Reply(_))));
}

/// CR M4-02-1: a thread whose process's binder file has its last close while the driver
/// reads that thread's memory, the one thing it does with its lock released. In the
/// service that is a SIGKILLed process (init stopping a service's process group): its
/// host fds close, the VFS ends the file and `release` frees the process, while one of
/// its threads is inside BC_TRANSACTION. Nothing holds the file the way a kernel ioctl
/// does, so the call has to find its process gone when it takes the lock again.
struct ClosesAt<'a> {
    th: &'a Th,
    driver: Arc<Driver>,
    proc: ProcId,
    at: u64,
    fired: AtomicBool,
}

impl<'a> ClosesAt<'a> {
    fn new(peer: &'a Peer, at: u64) -> ClosesAt<'a> {
        ClosesAt { th: &peer.th, driver: peer.driver.clone(), proc: peer.proc, at, fired: AtomicBool::new(false) }
    }
}

impl Caller for ClosesAt<'_> {
    fn pid(&self) -> i32 {
        self.th.pid()
    }
    fn tid(&self) -> i32 {
        self.th.tid()
    }
    fn euid(&self) -> u32 {
        self.th.euid()
    }
    fn read_mem(&self, addr: u64, out: &mut [u8]) -> Result<(), i64> {
        if addr == self.at && !self.fired.swap(true, Ordering::Relaxed) {
            self.driver.release(self.proc);
        }
        self.th.read_mem(addr, out)
    }
    fn read_mem_short(&self, addr: u64, out: &mut [u8]) -> usize {
        self.th.read_mem_short(addr, out)
    }
    fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        self.th.write_mem(addr, data)
    }
    fn waker(&self) -> Arc<dyn Waker> {
        self.th.waker()
    }
    fn sleep(&self) -> Sleep {
        self.th.sleep()
    }
    fn take_fd(&self, fd: i32) -> Result<GuestFile, i64> {
        self.th.take_fd(fd)
    }
    fn install_fd(&self, file: &GuestFile) -> Result<i32, i64> {
        self.th.install_fd(file)
    }
    fn close_fd(&self, fd: i32) {
        self.th.close_fd(fd)
    }
}

/// CR M4-02-1: the transaction of a sender whose file went while its data was read is
/// dropped, as a call made after the close would be; it was a panic ("live process").
#[test]
fn a_sender_closed_while_its_transaction_is_read() {
    let (driver, dev) = device();
    let server = open(&driver, dev, 100, 1000);
    server.manager();
    server.enter();
    server.settle();
    let client = open(&driver, dev, 200, 2000);
    client.enter();
    client.settle();
    let closing = ClosesAt::new(&client, DATA);
    let (r, _) = client.rw_with(&client.th, &closing, Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 7, 0)));
    assert!(closing.fired.load(Ordering::Relaxed));
    assert_eq!(r, EBADF);
    let brs = server.read();
    assert!(!brs.iter().any(|br| is_txn(br, 7)), "{brs:?}");
    // The driver goes on: another client's call gets through.
    let other = open(&driver, dev, 300, 3000);
    other.enter();
    other.settle();
    other.rw(Cmd::new().txn(BC_TRANSACTION, &call_txn(0, 8, TF_ONE_WAY)));
    let brs = server.read();
    assert!(brs.iter().any(|br| is_txn(br, 8)), "{brs:?}");
}

/// CR M4-02-1: the same for BINDER_SET_CONTEXT_MGR_EXT, which reads its flat object
/// first: the device is left without a manager, for another process to become.
#[test]
fn a_manager_closed_while_its_object_is_read() {
    let (driver, dev) = device();
    let first = open(&driver, dev, 1, 1000);
    first.th.mem.set(WORK, &[0u8; SIZE_FLAT]);
    let closing = ClosesAt::new(&first, WORK);
    assert_eq!(driver.ioctl(first.proc, &closing, BINDER_SET_CONTEXT_MGR_EXT, WORK, true).ret, EBADF);
    let second = open(&driver, dev, 2, 1000);
    assert_eq!(driver.ioctl(second.proc, &second.th, BINDER_SET_CONTEXT_MGR, 0, true).ret, 0);
}
