//! The goldfish graphics devices (M3-05) as the target image's out-of-tree modules show
//! them: `/dev/goldfish_pipe_dprctd` (misc 10:121), `/dev/goldfish_address_space`
//! (10:122), `/dev/goldfish_sync` (10:120), and the `sync_file` fds QUEUE_WORK hands
//! out. The target has no `/dev/goldfish_pipe` and no `/dev/dri` (01 §10.1), so neither
//! exists here. `gfxabi.rs` is the pure half: structures, allocator, fence arithmetic.
//!
//! The host side is a set of interfaces, so M3-06 can put the real backend behind them:
//! - pipe: a guest names a service with its first bytes, `pipe:<name>[:<args>]` and a
//!   NUL; `Gfx::set_service` says what stands behind a name. After the NUL every guest
//!   byte goes to the connection's `Endpoint`, and what the host has for the guest goes
//!   through its `GuestTx`. The placeholder socket is the data path (no NODE_F_SYNC), so
//!   guest read, write and poll never trap. Defaults here: `opengles` is a loopback,
//!   `refcount` and `GLProcessPipe` record what they are sent.
//! - address_space: the device's area is one memfd, `AREA_SIZE` long, and a block is the
//!   range of it at its device offset, so a host maps the same memory through
//!   `Gfx::area` at the offsets the guest uses.
//! - sync: each open of the device is a timeline; QUEUE_WORK takes its next point and
//!   asks the `SyncHost` to wait for the guest's GL fence, which the host answers with
//!   `TimelineRef::inc`. The default host only holds the work (nothing renders yet).

use crate::channel::Call;
use crate::gfxabi::{self, *};
use crate::shm::NodeAttrs;
use crate::vfs::{self, mkdev, File, Mapping, MmapReq, Node, OpenFile, Vfs};
use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

pub const PIPE_MINOR: u32 = 121;
pub const AS_MINOR: u32 = 122;
pub const SYNC_MINOR: u32 = 120;
/// The address-space area: 16 GiB, as large as the emulator's BAR.
pub const AREA_SIZE: u64 = 16 << 30;
/// The guest-physical address of area offset 0: what ALLOCATE's phys_addr and PING's
/// offset come back relative to. Above any guest RAM; nothing reads it as memory.
pub const AREA_PHYS: u64 = 0x10_0000_0000;
const AREA_NAME: &str = "goldfish_address_space";
/// A service name longer than this, still without its NUL, is refused.
const NAME_CAP: usize = 256;
/// Bytes one connection may have waiting for a guest that does not read. Past this the
/// host's bytes are dropped and counted: a stub must not grow without bound.
pub(crate) const TX_CAP: usize = 16 << 20;
const RECORD_CAP: usize = 1 << 20;
/// anon_inodefs, whose one inode every sync_file shares (as bpf's fds do).
const ANON_DEV: u64 = crate::blockabi::new_encode_dev(0, 13);
const ANON_INO: u64 = 1;
/// sockfs: what `fstat` of a socket shows, a device of its own.
const SOCK_DEV: u64 = crate::blockabi::new_encode_dev(0, 8);
const VSOCK_INO: u64 = 2;
/// `VMADDR_CID_HOST`, and the port libqemupipe's pipes take (its `VsockPort::Data`).
const VSOCK_CID_HOST: i64 = 2;
const VSOCK_PIPE_PORT: i64 = 5000;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}
fn os_err() -> i64 {
    err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
}
fn now_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}
/// The kernel takes `unsigned int cmd`; the register's upper half is the caller's noise.
fn cmd32(cmd: u64) -> u64 {
    cmd & 0xffff_ffff
}
fn read_arr<const N: usize>(call: &Call, addr: u64) -> Result<[u8; N], i64> {
    let mut b = [0u8; N];
    call.read_mem(addr, &mut b)?;
    Ok(b)
}

// ---------------------------------------------------------------------------------
// Pipe: services, endpoints, and the guest-bound byte queue.

/// The host side of one pipe connection.
pub trait Endpoint: Send + Sync {
    /// Guest bytes after the service name, in order. Runs on the vfs reactor: must not
    /// block. Replies go through the `GuestTx` the endpoint was made with.
    fn from_guest(&self, data: &[u8]);
    /// The guest's last reference is gone.
    fn closed(&self) {}
    /// For tests: what a recording endpoint holds.
    #[cfg(feature = "debug-switches")]
    fn recorded(&self) -> Option<Vec<u8>> {
        None
    }
}

/// What a pipe service name stands for.
pub trait Service: Send + Sync {
    /// A guest connected with `pipe:<name>[:<args>]`. Err is a positive errno: an
    /// unserved vsock pipe is held silent; the graphics device path hangs up (read EOF).
    fn connect(&self, args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32>;
}

struct Loopback(GuestTx);
impl Endpoint for Loopback {
    fn from_guest(&self, data: &[u8]) {
        self.0.send(data);
    }
}
pub struct LoopbackService;
impl Service for LoopbackService {
    fn connect(&self, _args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        Ok(Arc::new(Loopback(tx)))
    }
}

struct Record(Mutex<Vec<u8>>);
impl Endpoint for Record {
    fn from_guest(&self, data: &[u8]) {
        let mut rec = self.0.lock().expect("pipe record");
        let room = RECORD_CAP.saturating_sub(rec.len());
        rec.extend_from_slice(&data[..data.len().min(room)]);
    }
    #[cfg(feature = "debug-switches")]
    fn recorded(&self) -> Option<Vec<u8>> {
        Some(self.0.lock().expect("pipe record").clone())
    }
}
pub struct RecordService;
impl Service for RecordService {
    fn connect(&self, _args: &str, _tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        Ok(Arc::new(Record(Mutex::new(Vec::new()))))
    }
}

/// A host side that takes what the guest sends and never has anything for it (M3-04; was
/// `clipboard`'s until M6-11, whose ClipboardService acts as one while the App has no
/// stream open).
#[allow(dead_code)]
struct Sink;
impl Endpoint for Sink {
    fn from_guest(&self, _data: &[u8]) {}
}
#[allow(dead_code)]
pub struct SinkService;
impl Service for SinkService {
    fn connect(&self, _args: &str, _tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        Ok(Arc::new(Sink))
    }
}

#[derive(Default)]
struct TxState {
    queue: VecDeque<u8>,
    dropped: u64,
    /// Waiting in the pump's epoll for room.
    armed: bool,
    registered: bool,
    /// EOF for the guest once the queue is out.
    hangup: bool,
    gone: bool,
}

struct TxConn {
    id: u64,
    of: Weak<OpenFile>,
    pump: Weak<TxPump>,
    state: Mutex<TxState>,
}

/// Bytes for one pipe connection's guest reads. `send` never blocks: what the socket
/// cannot take now waits here, in order, and goes out as the guest reads.
#[derive(Clone)]
pub struct GuestTx(Arc<TxConn>);

impl GuestTx {
    /// Queue `data` after everything sent before. Returns how much was taken: all of it
    /// unless `TX_CAP` is reached or the guest is gone.
    pub fn send(&self, data: &[u8]) -> usize {
        let conn = &self.0;
        let mut st = conn.state.lock().expect("pipe tx");
        if st.gone || st.hangup {
            return 0;
        }
        let Some(of) = conn.of.upgrade() else { return 0 };
        let mut rest = data;
        if st.queue.is_empty() {
            rest = &rest[of.send(rest)..];
        }
        let take = rest.len().min(TX_CAP.saturating_sub(st.queue.len()));
        st.queue.extend(&rest[..take]);
        st.dropped += (rest.len() - take) as u64;
        if !st.queue.is_empty() {
            arm(conn, &mut st, &of);
        }
        data.len() - (rest.len() - take)
    }

    /// The guest reads EOF once what is queued is out: a refused or finished pipe.
    pub fn hang_up(&self) {
        let conn = &self.0;
        let mut st = conn.state.lock().expect("pipe tx");
        st.hangup = true;
        if st.queue.is_empty() {
            if let Some(of) = conn.of.upgrade() {
                of.hang_up();
            }
        }
    }

    #[cfg(feature = "debug-switches")]
    pub fn queued(&self) -> usize {
        self.0.state.lock().expect("pipe tx").queue.len()
    }

    #[cfg(feature = "debug-switches")]
    pub fn dropped(&self) -> u64 {
        self.0.state.lock().expect("pipe tx").dropped
    }

    /// For tests: a connection with no guest file behind it (sends go nowhere).
    #[cfg(test)]
    pub fn detached() -> GuestTx {
        GuestTx(Arc::new(TxConn { id: 0, of: Weak::new(), pump: Weak::new(), state: Mutex::default() }))
    }

    /// For tests: `hang_up` has been called.
    #[cfg(test)]
    pub fn hung_up(&self) -> bool {
        self.0.state.lock().expect("pipe tx").hangup
    }

    fn close(&self) {
        let mut st = self.0.state.lock().expect("pipe tx");
        st.gone = true;
        st.queue.clear();
        drop(st);
        if let Some(pump) = self.0.pump.upgrade() {
            pump.conns.lock().expect("tx pump").remove(&self.0.id);
        }
    }
}

/// Wait for room on the guest's socket: EPOLLOUT, once.
fn arm(conn: &TxConn, st: &mut TxState, of: &OpenFile) {
    if st.armed {
        return;
    }
    let (Some(pump), Some(fd)) = (conn.pump.upgrade(), of.peer_raw()) else { return };
    let Ok(epoll) = pump.epoll() else { return };
    let mut event = libc::epoll_event {
        events: (libc::EPOLLOUT | libc::EPOLLONESHOT) as u32,
        u64: conn.id,
    };
    let op = if st.registered { libc::EPOLL_CTL_MOD } else { libc::EPOLL_CTL_ADD };
    if unsafe { libc::epoll_ctl(epoll, op, fd, &mut event) } == 0 {
        st.armed = true;
        st.registered = true;
    }
}

fn flush(conn: &TxConn) {
    let mut st = conn.state.lock().expect("pipe tx");
    st.armed = false;
    let Some(of) = conn.of.upgrade() else { return };
    while !st.queue.is_empty() {
        let (n, whole) = {
            let (front, _) = st.queue.as_slices();
            let n = of.send(front);
            (n, n == front.len())
        };
        st.queue.drain(..n);
        if !whole || n == 0 {
            break;
        }
    }
    if !st.queue.is_empty() {
        arm(conn, &mut st, &of);
    } else if st.hangup {
        of.hang_up();
    }
}

/// One thread per instance that moves queued bytes out as guests make room.
struct TxPump {
    epoll: OnceLock<OwnedFd>,
    conns: Mutex<HashMap<u64, Weak<TxConn>>>,
    next: AtomicU64,
    me: Weak<TxPump>,
}

impl TxPump {
    fn new() -> Arc<TxPump> {
        Arc::new_cyclic(|me| TxPump {
            epoll: OnceLock::new(),
            conns: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            me: me.clone(),
        })
    }

    /// Made, with its thread, the first time a guest is slower than its host.
    fn epoll(&self) -> Result<RawFd, ()> {
        if let Some(fd) = self.epoll.get() {
            return Ok(fd.as_raw_fd());
        }
        let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if raw < 0 {
            return Err(());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        if self.epoll.set(fd).is_ok() {
            let me = self.me.clone();
            let _ = std::thread::Builder::new()
                .name("gfx-pipe-tx".into())
                .stack_size(64 * 1024)
                .spawn(move || pump_run(me));
        }
        Ok(self.epoll.get().expect("tx epoll").as_raw_fd())
    }

    fn conn(self: &Arc<Self>, of: Weak<OpenFile>) -> GuestTx {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let conn = Arc::new(TxConn { id, of, pump: Arc::downgrade(self), state: Mutex::default() });
        self.conns.lock().expect("tx pump").insert(id, Arc::downgrade(&conn));
        GuestTx(conn)
    }
}

fn pump_run(pump: Weak<TxPump>) {
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 32];
    loop {
        let Some(epoll) = pump.upgrade().and_then(|p| p.epoll.get().map(|fd| fd.as_raw_fd())) else {
            return;
        };
        let n = unsafe { libc::epoll_wait(epoll, events.as_mut_ptr(), events.len() as i32, 1000) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return;
        }
        let Some(p) = pump.upgrade() else { return };
        for event in &events[..n as usize] {
            let id = event.u64;
            let conn = p.conns.lock().expect("tx pump").get(&id).and_then(Weak::upgrade);
            if let Some(conn) = conn {
                flush(&conn);
            }
        }
    }
}

enum PipeState {
    Naming(Vec<u8>),
    Open {
        #[cfg(feature = "debug-switches")]
        service: String,
        ep: Arc<dyn Endpoint>,
    },
    Refused(#[cfg(feature = "debug-switches")] String),
}

pub struct PipeFile {
    gfx: Arc<Gfx>,
    sink_unserved: bool,
    tx: OnceLock<GuestTx>,
    state: Mutex<PipeState>,
    #[cfg(feature = "debug-switches")]
    to_host: AtomicU64,
}

/// `pipe:<name>[:<args>]`, as the emulator's pipe connector reads it.
fn parse_name(text: &[u8]) -> Option<(String, String)> {
    if text.len() > NAME_CAP {
        return None;
    }
    let text = std::str::from_utf8(text).ok()?.strip_prefix("pipe:")?;
    let (name, args) = text.split_once(':').unwrap_or((text, ""));
    (!name.is_empty()).then(|| (name.to_string(), args.to_string()))
}

/// Bound untrusted log text without cutting a UTF-8 character; Debug escapes controls.
fn logged_service(name: &str) -> &str {
    let mut end = name.len().min(64);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

// Keep selection testable without a reactor's GuestTx. Invalid names never connect.
fn connect_pipe(
    text: &[u8],
    sink_unserved: bool,
    connect: impl FnOnce(&str, &str) -> Result<Arc<dyn Endpoint>, i32>,
) -> Option<(String, Arc<dyn Endpoint>)> {
    let (name, args) = parse_name(text)?;
    let ep = match connect(&name, &args) {
        Ok(ep) => ep,
        Err(_) if sink_unserved => {
            static UNSERVED_LOGS: AtomicU32 = AtomicU32::new(0);
            if UNSERVED_LOGS
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < 16).then_some(n + 1))
                .is_ok()
            {
                // Parsing above established UTF-8 and the pipe: prefix. Include args
                // so separate unserved qemud channels can be identified.
                let service = std::str::from_utf8(&text[5..]).expect("parsed pipe name");
                eprintln!("appos-kernel: pipe {:?}: unserved, held silent", logged_service(service));
            }
            Arc::new(Sink)
        }
        Err(_) => return None,
    };
    Some((name, ep))
}

#[cfg(test)]
mod pipe_tests {
    use super::*;

    #[test]
    fn vsock_holds_unserved_pipes_silent() {
        for text in [
            b"pipe:QemuMiscPipe".as_slice(),
            b"pipe:qemud:camera",
            b"pipe:qemud:fingerprintlisten",
            b"pipe:qemud:boot-properties",
        ] {
            let (_, ep) = connect_pipe(text, true, |_, _| Err(libc::ENOENT)).unwrap();
            // The same stateless sink as SinkService: arbitrary writes are discarded.
            ep.from_guest(b"0004list");
            ep.from_guest(b"more bytes");
        }
    }

    #[test]
    fn graphics_refuses_unserved_pipes() {
        assert!(connect_pipe(b"pipe:qemud:camera", false, |_, _| Err(libc::ENOENT)).is_none());
    }

    #[test]
    fn vsock_refuses_invalid_and_overlong_names() {
        for text in [b"nopipeprefix".as_slice(), b"pipe:", b"pipe:\xff", &vec![b'x'; NAME_CAP + 1]] {
            assert!(connect_pipe(text, true, |_, _| panic!("invalid names must not connect")).is_none());
        }
        let mut long = b"pipe:".to_vec();
        long.resize(NAME_CAP + 1, b'x');
        assert!(connect_pipe(&long, true, |_, _| panic!("overlong name must not connect")).is_none());
    }

    #[test]
    fn served_pipe_keeps_its_endpoint_and_args() {
        for sink in [false, true] {
            let record = Arc::new(Record(Mutex::new(Vec::new())));
            let (name, ep) = connect_pipe(b"pipe:qemud:sensors", sink, |name, args| {
                assert_eq!((name, args), ("qemud", "sensors"));
                Ok(record.clone())
            })
            .unwrap();
            assert_eq!(name, "qemud");
            ep.from_guest(b"payload");
            assert_eq!(*record.0.lock().unwrap(), b"payload");
        }
    }

    #[test]
    fn log_name_is_bounded_and_debug_escaped() {
        let name = format!("{}é\n", "x".repeat(63));
        assert_eq!(logged_service(&name), "x".repeat(63));
        assert_eq!(format!("{:?}", logged_service("camera\n\"")), "\"camera\\n\\\"\"");
    }
}

impl PipeFile {
    fn refuse(&self, st: &mut PipeState, _name: String) {
        *st = PipeState::Refused(#[cfg(feature = "debug-switches")] _name);
        if let Some(tx) = self.tx.get() {
            tx.hang_up();
        }
    }

    /// For tests: 0 naming, 1 open, 2 refused.
    #[cfg(feature = "debug-switches")]
    pub fn stage(&self) -> i64 {
        match &*self.state.lock().expect("pipe") {
            PipeState::Naming(_) => 0,
            PipeState::Open { .. } => 1,
            PipeState::Refused(..) => 2,
        }
    }
    #[cfg(feature = "debug-switches")]
    pub fn service(&self) -> String {
        match &*self.state.lock().expect("pipe") {
            PipeState::Naming(_) => String::new(),
            PipeState::Open { service, .. } => service.clone(),
            PipeState::Refused(name) => name.clone(),
        }
    }
    #[cfg(feature = "debug-switches")]
    pub fn to_host(&self) -> u64 {
        self.to_host.load(Ordering::Relaxed)
    }
    #[cfg(feature = "debug-switches")]
    pub fn recorded(&self) -> Option<Vec<u8>> {
        match &*self.state.lock().expect("pipe") {
            PipeState::Open { ep, .. } => ep.recorded(),
            _ => None,
        }
    }
    #[cfg(feature = "debug-switches")]
    pub fn tx(&self) -> Option<&GuestTx> {
        self.tx.get()
    }
}

impl File for PipeFile {
    fn attached(&self, of: Weak<OpenFile>) {
        let _ = self.tx.set(self.gfx.pump.conn(of));
    }

    fn on_stream(&self, _of: &OpenFile, data: &[u8]) {
        // The open file's pump runs one callback at a time, so the endpoint may be
        // called with our lock released and the bytes stay in order.
        let mut st = self.state.lock().expect("pipe");
        let (ep, rest) = match &mut *st {
            PipeState::Open { ep, .. } => (ep.clone(), data),
            PipeState::Refused(..) => return,
            PipeState::Naming(buf) => {
                let Some(nul) = data.iter().position(|&b| b == 0) else {
                    buf.extend_from_slice(data);
                    if buf.len() > NAME_CAP {
                        let name = String::from_utf8_lossy(buf).into_owned();
                        self.refuse(&mut st, name);
                    }
                    return;
                };
                buf.extend_from_slice(&data[..nul]);
                let text = std::mem::take(buf);
                let shown = String::from_utf8_lossy(&text).into_owned();
                let Some(tx) = self.tx.get() else {
                    self.refuse(&mut st, shown);
                    return;
                };
                match connect_pipe(&text, self.sink_unserved, |name, args| self.gfx.connect(name, args, tx.clone())) {
                    Some((_name, ep)) => {
                        *st = PipeState::Open {
                            #[cfg(feature = "debug-switches")]
                            service: _name,
                            ep: ep.clone(),
                        };
                        (ep, &data[nul + 1..])
                    }
                    None => {
                        self.refuse(&mut st, shown);
                        return;
                    }
                }
            }
        };
        drop(st);
        if !rest.is_empty() {
            #[cfg(feature = "debug-switches")]
            self.to_host.fetch_add(rest.len() as u64, Ordering::Relaxed);
            ep.from_guest(rest);
        }
    }

    fn on_last_close(&self) {
        if let PipeState::Open { ep, .. } = &*self.state.lock().expect("pipe") {
            ep.closed();
        }
        if let Some(tx) = self.tx.get() {
            tx.close();
        }
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

// ---------------------------------------------------------------------------------
// Address space.

#[derive(Default)]
struct AsState {
    subdevice: Option<u64>,
    owned: Ranges,
    claimed: Ranges,
}

pub struct AsFile {
    gfx: Arc<Gfx>,
    st: Mutex<AsState>,
}

impl AsFile {
    fn allocate(&self, call: &Call, arg: u64) -> i64 {
        let req = match read_arr::<{ AllocateBlock::SIZE }>(call, arg) {
            Ok(b) => AllocateBlock::decode(&b),
            Err(errno) => return errno,
        };
        if let Err(errno) = self.gfx.area() {
            return errno;
        }
        let (offset, size) = match self.gfx.alloc.lock().expect("as alloc").alloc(req.size) {
            Ok(block) => block,
            Err(errno) => return err(errno),
        };
        let mut st = self.st.lock().expect("as file");
        st.owned.insert(offset, size).expect("a fresh block is nobody's");
        let reply = AllocateBlock { size, offset, phys_addr: AREA_PHYS + offset };
        if let Err(errno) = call.write_mem(arg, &reply.encode()) {
            let _ = st.owned.remove(offset);
            drop(st);
            self.gfx.release(offset);
            return errno;
        }
        0
    }

    fn deallocate(&self, call: &Call, arg: u64) -> i64 {
        let offset = match read_arr::<8>(call, arg) {
            Ok(b) => u64::from_le_bytes(b),
            Err(errno) => return errno,
        };
        if let Err(errno) = self.st.lock().expect("as file").owned.remove(offset) {
            return err(errno);
        }
        self.gfx.release(offset);
        0
    }

    fn ping(&self, call: &Call, arg: u64) -> i64 {
        let mut p = match read_arr::<{ Ping::SIZE }>(call, arg) {
            Ok(b) => Ping::decode(&b),
            Err(errno) => return errno,
        };
        gfxabi::ping(&mut self.st.lock().expect("as file").subdevice, &mut p, AREA_PHYS);
        call.write_mem(arg, &p.encode()).map_or_else(|errno| errno, |()| 0)
    }

    fn claim(&self, call: &Call, arg: u64) -> i64 {
        let c = match read_arr::<{ ClaimShared::SIZE }>(call, arg) {
            Ok(b) => ClaimShared::decode(&b),
            Err(errno) => return errno,
        };
        if c.offset.checked_add(c.size).map_or(true, |end| end > AREA_SIZE) {
            return err(libc::EINVAL);
        }
        match self.st.lock().expect("as file").claimed.insert(c.offset, c.size) {
            Ok(()) => 0,
            Err(errno) => err(errno),
        }
    }

    fn unclaim(&self, call: &Call, arg: u64) -> i64 {
        let offset = match read_arr::<8>(call, arg) {
            Ok(b) => u64::from_le_bytes(b),
            Err(errno) => return errno,
        };
        match self.st.lock().expect("as file").claimed.remove(offset) {
            Ok(_) => 0,
            Err(errno) => err(errno),
        }
    }

    /// For tests: 0 subdevice (-1 unset), 1 blocks owned, 2 ranges claimed.
    #[cfg(feature = "debug-switches")]
    pub fn stat(&self, which: i64) -> i64 {
        let st = self.st.lock().expect("as file");
        match which {
            0 => st.subdevice.map_or(-1, |t| t as i64),
            1 => st.owned.len() as i64,
            2 => st.claimed.len() as i64,
            _ => err(libc::EINVAL),
        }
    }
}

impl File for AsFile {
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        match cmd32(cmd) {
            AS_ALLOCATE_BLOCK => self.allocate(call, arg),
            AS_DEALLOCATE_BLOCK => self.deallocate(call, arg),
            AS_PING => self.ping(call, arg),
            AS_CLAIM_SHARED => self.claim(call, arg),
            AS_UNCLAIM_SHARED => self.unclaim(call, arg),
            _ => err(libc::ENOTTY),
        }
    }

    /// `as_mmap`: the range is inside one block this file allocated or claimed.
    fn mmap(&self, _of: &OpenFile, _call: &Call, req: &MmapReq) -> Result<Mapping, i64> {
        let len = req.len.checked_add(PAGE - 1).ok_or(err(libc::EINVAL))? & !(PAGE - 1);
        {
            let st = self.st.lock().expect("as file");
            if !st.owned.covers(req.off, len) && !st.claimed.covers(req.off, len) {
                return Err(err(libc::EPERM));
            }
        }
        let fd = self.gfx.area()?.try_clone().map_err(|e| err(e.raw_os_error().unwrap_or(libc::EIO)))?;
        Ok(Mapping { fd, off: req.off, prot: req.prot, flags: req.flags, notify: false, dontfork: false })
    }

    /// `as_release`: the blocks go back to the host with the file.
    fn on_last_close(&self) {
        let owned = self.st.lock().expect("as file").owned.drain();
        for (offset, _) in owned {
            self.gfx.release(offset);
        }
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

// ---------------------------------------------------------------------------------
// Sync: timelines, the host's wait, and sync_file.

/// What waits for a guest's GL fences.
pub trait SyncHost: Send + Sync {
    /// CMD_TRIGGER_HOST_WAIT: wait for host fence `glsync` on sync thread `thread`, then
    /// `timeline.inc(1)`. Must not block the caller.
    fn trigger_wait(&self, glsync: u64, thread: u64, timeline: TimelineRef);
}

/// Holds every wait: with no renderer nothing completes. Tests advance by hand.
pub struct HeldHost;
impl SyncHost for HeldHost {
    fn trigger_wait(&self, _glsync: u64, _thread: u64, _timeline: TimelineRef) {}
}

struct TlState {
    tl: Timeline,
    /// (point, sync file waiting on it).
    waiters: Vec<(u64, Weak<SyncFile>)>,
    works: u64,
    last_work: (u64, u64),
}

pub struct TimelineObj {
    context: u64,
    st: Mutex<TlState>,
}

impl TimelineObj {
    fn status(&self, seqno: u64) -> (i32, u64) {
        let st = self.st.lock().expect("timeline");
        (st.tl.status(seqno), st.tl.timestamp(seqno))
    }

    pub fn inc(&self, n: u32) -> u64 {
        let (value, ready) = {
            let mut st = self.st.lock().expect("timeline");
            let value = st.tl.inc(n, now_ns());
            let mut ready = Vec::new();
            let waiters = std::mem::take(&mut st.waiters);
            let (done, waiting): (Vec<_>, Vec<_>) =
                waiters.into_iter().partition(|(seq, _)| st.tl.status(*seq) != 0);
            st.waiters = waiting;
            ready.extend(done.into_iter().filter_map(|(_, f)| f.upgrade()));
            (value, ready)
        };
        for file in ready {
            file.check();
        }
        value
    }

    /// For tests: 0 value, 1 last point, 2 works triggered, 3 last glsync, 4 last thread,
    /// 5 sync files waiting.
    #[cfg(feature = "debug-switches")]
    pub fn stat(&self, which: i64) -> i64 {
        let st = self.st.lock().expect("timeline");
        match which {
            0 => st.tl.value() as i64,
            1 => st.tl.last_point() as i64,
            2 => st.works as i64,
            3 => st.last_work.0 as i64,
            4 => st.last_work.1 as i64,
            5 => st.waiters.iter().filter(|(_, f)| f.strong_count() > 0).count() as i64,
            _ => err(libc::EINVAL),
        }
    }
}

/// What a host keeps to answer a wait: the timeline lives while fences on it do.
#[derive(Clone)]
#[allow(dead_code)] // M3-06's host answers with it.
pub struct TimelineRef(Weak<TimelineObj>);
#[allow(dead_code)]
impl TimelineRef {
    /// CMD_SYNC_TIMELINE_INC. None once no fence or device file holds the timeline.
    pub fn inc(&self, n: u32) -> Option<u64> {
        self.0.upgrade().map(|tl| tl.inc(n))
    }
}

pub struct SyncDevFile {
    gfx: Arc<Gfx>,
    tl: Arc<TimelineObj>,
}

impl SyncDevFile {
    #[cfg(feature = "debug-switches")]
    pub fn timeline(&self) -> &Arc<TimelineObj> {
        &self.tl
    }

    fn queue_work(&self, call: &Call, arg: u64) -> i64 {
        let mut info = match read_arr::<{ QueueWork::SIZE }>(call, arg) {
            Ok(b) => QueueWork::decode(&b),
            Err(errno) => return errno,
        };
        let seqno = {
            let mut st = self.tl.st.lock().expect("timeline");
            st.works += 1;
            st.last_work = (info.glsync, info.syncthread);
            st.tl.point()
        };
        let file = SyncFile::new(vec![(self.tl.clone(), seqno)], [0; 32]);
        let fd = match self.gfx.install_sync(call, &file) {
            Ok(fd) => fd,
            Err(errno) => return errno,
        };
        info.fence_fd_out = fd;
        if let Err(errno) = call.write_mem(arg, &info.encode()) {
            let _ = call.close_guest_fd(fd);
            return errno;
        }
        let host = self.gfx.host.lock().expect("sync host").clone();
        host.trigger_wait(info.glsync, info.syncthread, TimelineRef(Arc::downgrade(&self.tl)));
        0
    }
}

impl File for SyncDevFile {
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        match cmd32(cmd) {
            SYNC_QUEUE_WORK => self.queue_work(call, arg),
            _ => err(libc::ENOTTY),
        }
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// One sync_file: a set of fences, readable for poll once all are signaled.
pub struct SyncFile {
    /// Sorted by context, one per context.
    fences: Vec<(Arc<TimelineObj>, u64)>,
    user_name: [u8; 32],
    of: OnceLock<Weak<OpenFile>>,
    me: Weak<SyncFile>,
}

impl SyncFile {
    fn new(fences: Vec<(Arc<TimelineObj>, u64)>, user_name: [u8; 32]) -> Arc<SyncFile> {
        Arc::new_cyclic(|me| SyncFile { fences, user_name, of: OnceLock::new(), me: me.clone() })
    }

    fn refs(&self) -> Vec<FenceRef> {
        self.fences.iter().map(|(tl, seqno)| FenceRef { context: tl.context, seqno: *seqno }).collect()
    }

    fn statuses(&self) -> Vec<(FenceRef, i32, u64)> {
        self.fences
            .iter()
            .map(|(tl, seqno)| {
                let (status, ts) = tl.status(*seqno);
                (FenceRef { context: tl.context, seqno: *seqno }, status, ts)
            })
            .collect()
    }

    pub fn status(&self) -> i32 {
        let all: Vec<i32> = self.statuses().iter().map(|s| s.1).collect();
        set_status(&all)
    }

    /// Wait on every fence still unsignaled, then look once: a signal in between is
    /// seen by one or the other.
    fn arm(&self) {
        for (tl, seqno) in &self.fences {
            let mut st = tl.st.lock().expect("timeline");
            if st.tl.status(*seqno) == 0 {
                st.waiters.push((*seqno, self.me.clone()));
            }
        }
        self.check();
    }

    fn check(&self) {
        if self.status() != 0 {
            if let Some(of) = self.of.get().and_then(Weak::upgrade) {
                of.raise();
            }
        }
    }

    fn name(&self) -> [u8; 32] {
        if self.user_name[0] != 0 {
            return self.user_name;
        }
        self.refs().first().map_or([0; 32], |f| fence_name(*f))
    }

    fn file_info(&self, call: &Call, arg: u64) -> i64 {
        let req = match read_arr::<{ FileInfo::SIZE }>(call, arg) {
            Ok(b) => FileInfo::decode(&b),
            Err(errno) => return errno,
        };
        let (head, infos) = match gfxabi::file_info(&req, self.name(), &self.statuses()) {
            Ok(answer) => answer,
            Err(errno) => return err(errno),
        };
        if !infos.is_empty() {
            let bytes: Vec<u8> = infos.iter().flat_map(|i| i.encode()).collect();
            if let Err(errno) = call.write_mem(head.sync_fence_info, &bytes) {
                return errno;
            }
        }
        call.write_mem(arg, &head.encode()).map_or_else(|errno| errno, |()| 0)
    }

    fn merge(&self, gfx: &Arc<Gfx>, call: &Call, arg: u64) -> i64 {
        let mut data = match read_arr::<{ MergeData::SIZE }>(call, arg) {
            Ok(b) => MergeData::decode(&b),
            Err(errno) => return errno,
        };
        if let Err(errno) = data.check() {
            return err(errno);
        }
        let other = match gfx.sync_file_of(call, data.fd2) {
            Ok(other) => other,
            Err(errno) => return errno,
        };
        let mut timelines: HashMap<u64, Arc<TimelineObj>> = HashMap::new();
        for (tl, _) in self.fences.iter().chain(other.fences.iter()) {
            timelines.entry(tl.context).or_insert_with(|| tl.clone());
        }
        let fences = merge(&self.refs(), &other.refs())
            .into_iter()
            .map(|f| (timelines[&f.context].clone(), f.seqno))
            .collect();
        let file = SyncFile::new(fences, name32(&data.name));
        let fd = match gfx.install_sync(call, &file) {
            Ok(fd) => fd,
            Err(errno) => return errno,
        };
        data.fence = fd;
        if let Err(errno) = call.write_mem(arg, &data.encode()) {
            let _ = call.close_guest_fd(fd);
            return errno;
        }
        0
    }
}

/// The guest fd's file, as an open file of the sync_file node.
struct SyncFd {
    gfx: Arc<Gfx>,
    file: Arc<SyncFile>,
}

impl File for SyncFd {
    fn attached(&self, of: Weak<OpenFile>) {
        let _ = self.file.of.set(of);
    }

    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        match cmd32(cmd) {
            SYNC_IOC_FILE_INFO => self.file.file_info(call, arg),
            SYNC_IOC_MERGE => self.file.merge(&self.gfx, call, arg),
            _ => err(libc::ENOTTY),
        }
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// No path reaches the sync_file inode; only a call hands its files out.
struct AnonNode;
impl Node for AnonNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Err(err(libc::ENXIO))
    }
    fn mode_checked(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------
// The instance's devices.

pub struct Gfx {
    vfs: Arc<Vfs>,
    me: Weak<Gfx>,
    services: Mutex<HashMap<String, Arc<dyn Service>>>,
    pump: Arc<TxPump>,
    area: OnceLock<OwnedFd>,
    alloc: Mutex<BlockAlloc>,
    host: Mutex<Arc<dyn SyncHost>>,
    contexts: AtomicU64,
    sync_node: OnceLock<u32>,
    vsock_node: OnceLock<u32>,
    clipboard: Arc<crate::clipboard::ClipboardService>,
}

fn misc_node(name: &str, minor: u32) -> NodeAttrs {
    NodeAttrs {
        path: format!("/dev/{name}"),
        link: None,
        mode: libc::S_IFCHR | 0o666,
        rdev: mkdev(10, minor),
        // What ueventd.rc leaves them as on the target: 0666 system system.
        uid: 1000,
        gid: 1000,
        flags: 0,
        dev: crate::storage::DEVTMPFS_DEV,
        ino: 0x100 + minor as u64,
        size: 0,
    }
}

impl Gfx {
    pub fn new(vfs: Arc<Vfs>) -> Arc<Gfx> {
        let mut services: HashMap<String, Arc<dyn Service>> = HashMap::new();
        services.insert("opengles".into(), Arc::new(LoopbackService));
        services.insert("refcount".into(), Arc::new(RecordService));
        services.insert("GLProcessPipe".into(), Arc::new(RecordService));
        // M3-04: the emulator's qemud channels (sensors), reached over vsock.
        services.insert("qemud".into(), Arc::new(crate::qemud::QemudService::new(0)));
        // M6-11 (docs/12 §11.1): the guest's clipboard, a Sink until the App opens it.
        let clipboard = crate::clipboard::ClipboardService::new();
        services.insert(crate::clipboard::PIPE.into(), clipboard.clone());
        Arc::new_cyclic(|me| Gfx {
            vfs,
            me: me.clone(),
            services: Mutex::new(services),
            pump: TxPump::new(),
            area: OnceLock::new(),
            alloc: Mutex::new(BlockAlloc::new(AREA_SIZE)),
            host: Mutex::new(Arc::new(HeldHost)),
            contexts: AtomicU64::new(1),
            sync_node: OnceLock::new(),
            vsock_node: OnceLock::new(),
            clipboard,
        })
    }

    /// The `clipboard` pipe service (M6-11), for ctl.rs's open-pipe clipboard.
    pub fn clipboard(&self) -> &Arc<crate::clipboard::ClipboardService> {
        &self.clipboard
    }

    /// The three device nodes and the sync_file inode.
    pub fn register(self: &Arc<Self>) {
        let me = self.clone();
        let pipe = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(PipeFile {
                gfx: me.clone(),
                sink_unserved: false,
                tx: OnceLock::new(),
                state: Mutex::new(PipeState::Naming(Vec::new())),
                #[cfg(feature = "debug-switches")]
                to_host: AtomicU64::new(0),
            }))
        };
        let me = self.clone();
        let space = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(AsFile { gfx: me.clone(), st: Mutex::default() }))
        };
        let me = self.clone();
        let sync = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            let context = me.contexts.fetch_add(1, Ordering::Relaxed);
            let st = TlState { tl: Timeline::new(), waiters: Vec::new(), works: 0, last_work: (0, 0) };
            Ok(Arc::new(SyncDevFile { gfx: me.clone(), tl: Arc::new(TimelineObj { context, st: Mutex::new(st) }) }))
        };
        self.vfs.register(&misc_node("goldfish_pipe_dprctd", PIPE_MINOR), Arc::new(pipe)).expect("pipe node");
        self.vfs.register(&misc_node("goldfish_address_space", AS_MINOR), Arc::new(space)).expect("as node");
        self.vfs.register(&misc_node("goldfish_sync", SYNC_MINOR), Arc::new(sync)).expect("sync node");
        let anon = NodeAttrs {
            path: "anon:sync_file".into(),
            link: Some("anon_inode:sync_file".into()),
            mode: 0o600,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: 0,
            dev: ANON_DEV,
            ino: ANON_INO,
            size: 0,
        };
        let node = self.vfs.register(&anon, Arc::new(AnonNode)).expect("sync_file node");
        let _ = self.sync_node.set(node);
        let vsock = NodeAttrs {
            path: "anon:vsock".into(),
            link: Some("socket:[vsock]".into()),
            mode: libc::S_IFSOCK | 0o777,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: 0,
            dev: SOCK_DEV,
            ino: VSOCK_INO,
            size: 0,
        };
        let node = self.vfs.register(&vsock, Arc::new(VsockNode(self.clone()))).expect("vsock node");
        let _ = self.vsock_node.set(node);
    }

    /// What stands behind pipe service `name` from now on (M3-06: the real backend).
    #[allow(dead_code)]
    pub fn set_service(&self, name: &str, service: Arc<dyn Service>) {
        self.services.lock().expect("pipe services").insert(name.into(), service);
    }

    #[allow(dead_code)]
    pub fn set_sync_host(&self, host: Arc<dyn SyncHost>) {
        *self.host.lock().expect("sync host") = host;
    }

    fn connect(&self, name: &str, args: &str, tx: GuestTx) -> Result<Arc<dyn Endpoint>, i32> {
        let service = self.services.lock().expect("pipe services").get(name).cloned();
        service.ok_or(libc::ENOENT)?.connect(args, tx)
    }

    /// The address-space area: a host maps block `offset` of the guest at `offset` here.
    pub fn area(&self) -> Result<&OwnedFd, i64> {
        if let Some(fd) = self.area.get() {
            return Ok(fd);
        }
        let name = CString::new(AREA_NAME).expect("area name");
        let raw = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_CLOEXEC) };
        if raw < 0 {
            return Err(os_err());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
        // Sparse: memfd is VM_NORESERVE, so only touched pages cost anything.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), AREA_SIZE as libc::off_t) } != 0 {
            return Err(os_err());
        }
        let _ = self.area.set(fd);
        Ok(self.area.get().expect("area"))
    }

    /// A block is back with the host: its pages go, so the next block there reads zero.
    fn release(&self, offset: u64) {
        let Ok(size) = self.alloc.lock().expect("as alloc").free(offset) else { return };
        if let Some(fd) = self.area.get() {
            unsafe {
                libc::fallocate(
                    fd.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    offset as libc::off_t,
                    size as libc::off_t,
                )
            };
        }
    }

    fn install_sync(&self, call: &Call, file: &Arc<SyncFile>) -> Result<i32, i64> {
        let gfx = self.me.upgrade().expect("gfx");
        let node = *self.sync_node.get().ok_or(err(libc::ENODEV))?;
        let fd = SyncFd { gfx, file: file.clone() };
        let (guest_fd, _) = self.vfs.install(call, node, libc::O_RDONLY as u32, Arc::new(fd))?;
        file.arm();
        Ok(guest_fd)
    }

    /// `sync_file_fdget`: ENOENT for a fd that is no sync_file.
    fn sync_file_of(&self, call: &Call, fd: i32) -> Result<Arc<SyncFile>, i64> {
        let file = call.guest_file(fd)?;
        let key = vfs::fstat_key(file.as_raw_fd()).map_err(|_| err(libc::ENOENT))?;
        let of = self.vfs.file_by_key(key.0, key.1).ok_or(err(libc::ENOENT))?;
        let sync = of.file().as_any().and_then(|a| a.downcast_ref::<SyncFd>()).ok_or(err(libc::ENOENT))?;
        Ok(sync.file.clone())
    }
}

// ---------------------------------------------------------------------------------
// vsock (M3-04): the emulator's other way to a pipe.

/// A socket(AF_VSOCK, SOCK_STREAM). libqemupipe opens every pipe that is not graphics
/// (`qemud:sensors`, `qemud:boot-properties`, ...) by connecting to port 5000 of the host
/// and then names it as it would on `/dev/goldfish_pipe_dprctd`: once connected to that
/// port the socket is a pipe connection. Bytes written before the connect are dropped,
/// where the kernel would have failed the write with ENOTCONN (the placeholder is the data
/// path, so a write cannot fail here).
/// Valid but unserved pipes stay connected, discard writes and never reply.
struct VsockFile {
    pipe: PipeFile,
    connected: std::sync::atomic::AtomicBool,
}

impl File for VsockFile {
    fn attached(&self, of: Weak<OpenFile>) {
        self.pipe.attached(of);
    }
    fn on_stream(&self, of: &OpenFile, data: &[u8]) {
        if self.connected.load(Ordering::Acquire) {
            self.pipe.on_stream(of, data);
        }
    }
    fn on_last_close(&self) {
        self.pipe.on_last_close();
    }
    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// No path reaches it: only `VSOCK_SOCKET` hands it out, to any process, as socket(2) does.
struct VsockNode(Arc<Gfx>);
impl Node for VsockNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Ok(Arc::new(VsockFile {
            pipe: PipeFile {
                gfx: self.0.clone(),
                sink_unserved: true,
                tx: OnceLock::new(),
                state: Mutex::new(PipeState::Naming(Vec::new())),
                #[cfg(feature = "debug-switches")]
                to_host: AtomicU64::new(0),
            },
            connected: std::sync::atomic::AtomicBool::new(false),
        }))
    }
    fn mode_checked(&self) -> bool {
        false
    }
}

/// `APPOS_NR_VSOCK`, proto.h.
pub fn vsock(call: &Call) -> i64 {
    let a = &call.args;
    let inst = call.inst();
    match a[0] {
        appos_proto::VSOCK_SOCKET => inst.storage.gfx.vsock_node.get().map_or(err(libc::EAFNOSUPPORT), |&n| n as i64),
        appos_proto::VSOCK_CONNECT => {
            let Some(of) = inst.vfs.file_by_key(a[1] as u64, a[2] as u64) else { return err(libc::EINVAL) };
            let Some(sock) = of.file().as_any().and_then(|x| x.downcast_ref::<VsockFile>()) else {
                return err(libc::EINVAL);
            };
            if a[3] != VSOCK_CID_HOST {
                return err(libc::ENETUNREACH);
            }
            if a[4] != VSOCK_PIPE_PORT {
                return err(libc::ECONNREFUSED);
            }
            if sock.connected.swap(true, Ordering::AcqRel) {
                return err(libc::EISCONN);
            }
            0
        }
        _ => err(libc::EINVAL),
    }
}

/// `APPOS_TEST_GFX` (`--test-ops`): args[1] the sub-op, args[2] a ref, then its own.
#[cfg(feature = "debug-switches")]
pub fn test_op(call: &Call) -> i64 {
    use appos_proto::*;
    let a = &call.args;
    let vfs = &call.inst().vfs;
    let Some(of) = vfs.file_of(a[2]) else { return err(libc::ESTALE) };
    // What the guest wrote before this call happened before it, as for a VFD call.
    vfs.settle(&of);
    let any = of.file().as_any();
    match a[1] {
        GFX_PIPE_STAT => {
            let Some(pipe) = any.and_then(|x| x.downcast_ref::<PipeFile>()) else { return err(libc::EINVAL) };
            match a[3] {
                0 => pipe.stage(),
                1 => pipe.to_host() as i64,
                2 => pipe.tx().map_or(0, |t| t.queued() as i64),
                3 => pipe.tx().map_or(0, |t| t.dropped() as i64),
                _ => err(libc::EINVAL),
            }
        }
        GFX_PIPE_NAME | GFX_PIPE_RECORD => {
            let Some(pipe) = any.and_then(|x| x.downcast_ref::<PipeFile>()) else { return err(libc::EINVAL) };
            let bytes = if a[1] == GFX_PIPE_NAME {
                pipe.service().into_bytes()
            } else {
                match pipe.recorded() {
                    Some(rec) => rec,
                    None => return err(libc::ENODATA),
                }
            };
            let n = bytes.len().min(a[4].max(0) as usize);
            match call.write_mem(a[3] as u64, &bytes[..n]) {
                Ok(()) => bytes.len() as i64,
                Err(errno) => errno,
            }
        }
        GFX_AS_STAT => match any.and_then(|x| x.downcast_ref::<AsFile>()) {
            Some(file) => file.stat(a[3]),
            None => err(libc::EINVAL),
        },
        GFX_SYNC_INC => match any.and_then(|x| x.downcast_ref::<SyncDevFile>()) {
            Some(dev) => dev.timeline().inc(a[3].clamp(0, u32::MAX as i64) as u32) as i64,
            None => err(libc::EINVAL),
        },
        GFX_SYNC_STAT => match any.and_then(|x| x.downcast_ref::<SyncDevFile>()) {
            Some(dev) => dev.timeline().stat(a[3]),
            None => err(libc::EINVAL),
        },
        GFX_FENCE_STATUS => match any.and_then(|x| x.downcast_ref::<SyncFd>()) {
            Some(fd) => fd.file.status() as i64,
            None => err(libc::EINVAL),
        },
        _ => err(libc::EINVAL),
    }
}
