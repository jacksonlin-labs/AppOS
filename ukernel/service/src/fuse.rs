//! `/dev/fuse`, 10:229 (docs/12 §8.2): the handshake is real, the data plane is not.
//!
//! A FUSE mount (`storage.rs`, `mount_fuse`) takes the session behind its `fd=` and
//! queues one `FUSE_INIT`, as `fuse_fill_super` → `fuse_send_init` do. The daemon reads
//! it, answers, and from then on finds nothing more to read: every file operation on
//! the mount is the VFS's own, on the lower directory the mount is a view of. The
//! session stays idle, its readers blocked, until the last mount of it goes
//! (`fuse_abort_conn`: reads and writes get ENODEV) — which is how a daemon's loop
//! ends on a real kernel too.
//!
//! Protocol numbers are the image kernel's (android14-6.1, `include/uapi/linux/fuse.h`,
//! 7.38). What `FUSE_INIT` offers is the least a daemon needs: no splice (the daemon
//! would `splice` from this fd), no passthrough or fuse-bpf (the data plane is ours, not
//! the daemon's), no writeback cache.
//!
//! A full request path — `LOOKUP`, `GETATTR`, `READ`… sent to the daemon, the upgrade
//! route of §8.5 — would queue more requests through `Conn::queue` and match their
//! replies in `Conn::reply`; nothing else here assumes the INIT is the only one.

use crate::channel::{Call, Wait};
use crate::shm::NodeAttrs;
use crate::vfs::{self, mkdev, File, OpenFile, Vfs};
use appos_proto::NODE_F_SYNC;
use std::collections::{HashMap, VecDeque};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const FUSE_MINOR: u32 = 229;
const MISC_MAJOR: u32 = 10;

pub const KERNEL_VERSION: u32 = 7;
pub const KERNEL_MINOR_VERSION: u32 = 38;
pub const FUSE_INIT: u32 = 26;
const FUSE_NOTIFY_INVAL_INODE: i32 = 2;
const FUSE_NOTIFY_INVAL_ENTRY: i32 = 3;
const FUSE_NOTIFY_DELETE: i32 = 6;

pub const FUSE_ASYNC_READ: u32 = 1 << 0;
pub const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
pub const FUSE_BIG_WRITES: u32 = 1 << 5;
pub const FUSE_DONT_MASK: u32 = 1 << 6;
pub const FUSE_MAX_PAGES: u32 = 1 << 22;
/// What INIT offers. The kernel offers far more (`fuse_send_init`); these are the ones
/// that change nothing a passthrough view would have to honour.
pub const INIT_FLAGS: u32 = FUSE_ASYNC_READ | FUSE_ATOMIC_O_TRUNC | FUSE_BIG_WRITES | FUSE_DONT_MASK | FUSE_MAX_PAGES;
/// `VM_READAHEAD_PAGES` pages: `fuse_send_init` offers the bdi's readahead.
const MAX_READAHEAD: u32 = 128 * 1024;

pub const IN_HEADER: usize = 40;
pub const OUT_HEADER: usize = 16;
const INIT_IN: usize = 64;
/// `FUSE_MIN_READ_BUFFER`.
pub const MIN_READ_BUFFER: usize = 8192;
/// `process_init_reply`'s floor for `max_write`: one page.
const DEFAULT_MAX_WRITE: u32 = 4096;
/// A reply longer than this is no reply to anything this session sent.
const MAX_REPLY: usize = 1 << 20;
/// `FUSE_DEV_IOC_CLONE`: `_IOR(229, 0, uint32_t)`.
pub const FUSE_DEV_IOC_CLONE: u64 = 0x8004_e500;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// The options of a `mount -t fuse` (`fuse_parse_param`): `fd`, `rootmode`,
/// `user_id`, `group_id` are required; LSM context options are the LSM's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountOpts {
    pub fd: i32,
    pub rootmode: u32,
    pub user_id: u32,
    pub group_id: u32,
    pub default_permissions: bool,
    pub allow_other: bool,
    pub max_read: Option<u32>,
}

impl MountOpts {
    pub fn parse(data: &str) -> Result<MountOpts, i32> {
        let (mut fd, mut rootmode, mut user_id, mut group_id) = (None, None, None, None);
        let mut opts = MountOpts {
            fd: -1,
            rootmode: 0,
            user_id: 0,
            group_id: 0,
            default_permissions: false,
            allow_other: false,
            max_read: None,
        };
        // A quoted context may hold commas: `context="u:object_r:x:s0"` has none, but
        // MLS ranges do. Split outside quotes.
        let mut parts = Vec::new();
        let (mut start, mut quoted) = (0, false);
        for (i, c) in data.char_indices() {
            match c {
                '"' => quoted = !quoted,
                ',' if !quoted => {
                    parts.push(&data[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        parts.push(&data[start..]);
        for part in parts.into_iter().filter(|p| !p.is_empty()) {
            let (key, value) = match part.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (part, None),
            };
            let num = |radix: u32| value.and_then(|v| u32::from_str_radix(v, radix).ok()).ok_or(libc::EINVAL);
            match key {
                "fd" => fd = Some(i32::try_from(num(10)?).map_err(|_| libc::EINVAL)?),
                "rootmode" => rootmode = Some(num(8)?),
                "user_id" => user_id = Some(num(10)?),
                "group_id" => group_id = Some(num(10)?),
                "default_permissions" if value.is_none() => opts.default_permissions = true,
                "allow_other" if value.is_none() => opts.allow_other = true,
                "max_read" => opts.max_read = Some(num(10)?),
                "context" | "fscontext" | "defcontext" | "rootcontext" | "seclabel" => {}
                _ => return Err(libc::EINVAL),
            }
        }
        let (Some(fd), Some(rootmode), Some(user_id), Some(group_id)) = (fd, rootmode, user_id, group_id) else {
            return Err(libc::EINVAL);
        };
        // `fuse_valid_type`: the root is a directory, or something a file mount allows.
        if rootmode & libc::S_IFMT != libc::S_IFDIR {
            return Err(libc::EINVAL);
        }
        opts.fd = fd;
        opts.rootmode = rootmode;
        opts.user_id = user_id;
        opts.group_id = group_id;
        Ok(opts)
    }

    /// What `/proc/mounts` shows after the generic options (`fuse_show_options`).
    pub fn shown(&self) -> String {
        let mut out = format!(",user_id={},group_id={}", self.user_id, self.group_id);
        if self.default_permissions {
            out.push_str(",default_permissions");
        }
        if self.allow_other {
            out.push_str(",allow_other");
        }
        if let Some(n) = self.max_read.filter(|&n| n != u32::MAX) {
            out.push_str(&format!(",max_read={n}"));
        }
        out
    }
}

/// What the daemon's INIT reply settled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Negotiated {
    pub major: u32,
    pub minor: u32,
    pub flags: u32,
    pub max_write: u32,
    pub max_pages: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// INIT queued or read, no reply yet.
    Init,
    Ready(Negotiated),
    /// The reply was an error or unusable (`process_init_reply`: `conn_error`).
    Refused(i32),
    /// `fuse_abort_conn`: the last mount went, or the daemon's last fd.
    Aborted,
}

struct ConnState {
    phase: Phase,
    queue: VecDeque<Vec<u8>>,
    /// Sent, waiting for a reply: unique → opcode.
    sent: HashMap<u64, u32>,
    next_unique: u64,
    /// The wake fd holds a count: the queue is non-empty or the session is over.
    signalled: bool,
    /// Device files attached to it (the first and its clones).
    files: u32,
    target: String,
}

/// One FUSE connection: what `struct fuse_conn` is to the kernel.
pub struct Conn {
    pub id: u64,
    st: Mutex<ConnState>,
    /// Readable while a reader has something to come back for.
    wake: OwnedFd,
}

impl Conn {
    fn new(target: &str) -> Result<Arc<Conn>, i32> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(libc::ENOMEM);
        }
        Ok(Arc::new(Conn {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            st: Mutex::new(ConnState {
                phase: Phase::Init,
                queue: VecDeque::new(),
                sent: HashMap::new(),
                next_unique: 0,
                signalled: false,
                files: 0,
                target: target.to_owned(),
            }),
            wake: unsafe { OwnedFd::from_raw_fd(fd) },
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ConnState> {
        self.st.lock().expect("fuse conn")
    }

    #[cfg(test)]
    fn phase(&self) -> Phase {
        self.lock().phase
    }

    /// Keep the wake fd's level equal to "a reader should look again".
    fn level(&self, st: &mut ConnState) {
        let want = st.phase == Phase::Aborted || !st.queue.is_empty();
        if want && !st.signalled {
            let one = 1u64.to_ne_bytes();
            unsafe { libc::write(self.wake.as_raw_fd(), one.as_ptr().cast(), 8) };
            st.signalled = true;
        } else if !want && st.signalled {
            let mut buf = [0u8; 8];
            unsafe { libc::read(self.wake.as_raw_fd(), buf.as_mut_ptr().cast(), 8) };
            st.signalled = false;
        }
    }

    /// Queue one request; `body` follows the header. Returns its unique.
    pub fn queue(&self, opcode: u32, nodeid: u64, body: &[u8]) -> Result<u64, i32> {
        let mut st = self.lock();
        if st.phase == Phase::Aborted {
            return Err(libc::ENOTCONN);
        }
        // `fuse_get_unique`: FUSE_REQ_ID_STEP apart, the first 2.
        st.next_unique += 2;
        let unique = st.next_unique;
        let len = IN_HEADER + body.len();
        let mut req = Vec::with_capacity(len);
        req.extend_from_slice(&(len as u32).to_le_bytes());
        req.extend_from_slice(&opcode.to_le_bytes());
        req.extend_from_slice(&unique.to_le_bytes());
        req.extend_from_slice(&nodeid.to_le_bytes());
        // uid, gid, pid: INIT goes with `nocreds`; total_extlen, padding.
        req.extend_from_slice(&[0u8; 16]);
        req.extend_from_slice(body);
        st.queue.push_back(req);
        st.sent.insert(unique, opcode);
        self.level(&mut st);
        Ok(unique)
    }

    /// `fuse_send_init`.
    fn send_init(&self) -> Result<u64, i32> {
        let mut body = [0u8; INIT_IN];
        body[0..4].copy_from_slice(&KERNEL_VERSION.to_le_bytes());
        body[4..8].copy_from_slice(&KERNEL_MINOR_VERSION.to_le_bytes());
        body[8..12].copy_from_slice(&MAX_READAHEAD.to_le_bytes());
        body[12..16].copy_from_slice(&INIT_FLAGS.to_le_bytes());
        self.queue(FUSE_INIT, 0, &body)
    }

    /// The next request for a read of `room` bytes: `Ok(None)` when there is none yet
    /// (`fuse_dev_do_read`).
    ///
    /// The kernel refuses a read with less room than a header, a `fuse_write_in` and
    /// `max_write`. That check cannot be made here: the VFS hands a file at most
    /// `RW_CHUNK` (1 MiB) of a guest's buffer per call, and MediaProvider negotiates a
    /// `max_write` of exactly 1 MiB, so its 1 MiB + 4 KiB reads arrive as 1 MiB and would
    /// all be refused (M7-02, Pixel 5 run1: the daemon's loop ended on the EINVAL right
    /// after INIT). The room asked is for the request itself, at least
    /// `FUSE_MIN_READ_BUFFER`. A full request path (§8.5) whose WRITE requests can carry
    /// `max_write` bytes needs the guest's whole length at this point instead.
    pub fn take(&self, room: usize) -> Result<Option<Vec<u8>>, i32> {
        let mut st = self.lock();
        if st.phase == Phase::Aborted {
            return Err(libc::ENODEV);
        }
        if room < MIN_READ_BUFFER || st.queue.front().is_some_and(|r| r.len() > room) {
            return Err(libc::EINVAL);
        }
        let req = st.queue.pop_front();
        self.level(&mut st);
        Ok(req)
    }

    /// One whole write from the daemon (`fuse_dev_do_write`): the bytes it took, or why not.
    pub fn reply(&self, msg: &[u8]) -> Result<usize, i32> {
        let mut st = self.lock();
        if st.phase == Phase::Aborted {
            return Err(libc::ENODEV);
        }
        if msg.len() < OUT_HEADER || msg.len() > MAX_REPLY {
            return Err(libc::EINVAL);
        }
        let len = u32::from_le_bytes(msg[0..4].try_into().unwrap()) as usize;
        let error = i32::from_le_bytes(msg[4..8].try_into().unwrap());
        let unique = u64::from_le_bytes(msg[8..16].try_into().unwrap());
        if len != msg.len() {
            return Err(libc::EINVAL);
        }
        if unique == 0 {
            // A notification (`fuse_notify`). There are no inodes or dentries here for
            // it to act on: what the kernel answers for one it does not hold.
            return match error {
                FUSE_NOTIFY_INVAL_INODE | FUSE_NOTIFY_INVAL_ENTRY | FUSE_NOTIFY_DELETE => Err(libc::ENOENT),
                _ => Err(libc::EINVAL),
            };
        }
        // Errors are 0 or a negated errno (`fuse_dev_do_write`).
        if error > 0 || error < -4095 {
            return Err(libc::EINVAL);
        }
        let Some(opcode) = st.sent.remove(&unique) else { return Err(libc::ENOENT) };
        if opcode == FUSE_INIT {
            st.phase = match init_reply(error, &msg[OUT_HEADER..]) {
                Ok(n) => Phase::Ready(n),
                Err(e) => Phase::Refused(e),
            };
            eprintln!("appos-kernel: fuse {} at {}: INIT answered, {:?}", self.id, st.target, st.phase);
        }
        Ok(msg.len())
    }

    /// `fuse_abort_conn`.
    pub fn abort(&self) {
        let mut st = self.lock();
        if st.phase != Phase::Aborted {
            st.phase = Phase::Aborted;
            st.queue.clear();
            st.sent.clear();
            self.level(&mut st);
            eprintln!("appos-kernel: fuse {} at {}: aborted", self.id, st.target);
        }
    }
}

/// `process_init_reply`.
pub fn init_reply(error: i32, out: &[u8]) -> Result<Negotiated, i32> {
    if error != 0 {
        return Err(-error);
    }
    let word = |at: usize| out.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let (Some(major), Some(minor)) = (word(0), word(4)) else { return Err(libc::EPROTO) };
    if major != KERNEL_VERSION {
        return Err(libc::EPROTO);
    }
    let flags = word(12).unwrap_or(0) & INIT_FLAGS;
    // `fc->max_write = arg->minor < 5 ? 4096 : arg->max_write`, at least 4096.
    let max_write = if minor < 5 { DEFAULT_MAX_WRITE } else { word(20).unwrap_or(DEFAULT_MAX_WRITE) }.max(DEFAULT_MAX_WRITE);
    let max_pages = if flags & FUSE_MAX_PAGES != 0 {
        out.get(28..30).map_or(1, |b| u16::from_le_bytes(b.try_into().unwrap()).max(1))
    } else {
        0
    };
    Ok(Negotiated { major, minor, flags, max_write, max_pages })
}

/// One open of `/dev/fuse`: a `struct fuse_dev` that a mount or a clone attaches.
pub struct DevFile {
    conn: OnceLock<Arc<Conn>>,
    nonblock: bool,
    vfs: Arc<Vfs>,
    /// The bytes of one write, which may come in several rounds.
    pending: Mutex<Vec<u8>>,
}

impl DevFile {
    fn attach(&self, conn: &Arc<Conn>) -> Result<(), i32> {
        self.conn.set(conn.clone()).map_err(|_| libc::EINVAL)?;
        conn.lock().files += 1;
        Ok(())
    }
}

/// The device file behind a guest's fd, if that is what it is.
fn dev_file(vfs: &Vfs, call: &Call, fd: i32) -> Result<Arc<OpenFile>, i32> {
    let file = call.guest_file(fd).map_err(|e| (-e) as i32)?;
    let key = vfs::fstat_key(file.as_raw_fd()).map_err(|_| libc::EINVAL)?;
    let of = vfs.file_by_key(key.0, key.1).ok_or(libc::EINVAL)?;
    if of.file().as_any().and_then(|a| a.downcast_ref::<DevFile>()).is_none() {
        return Err(libc::EINVAL);
    }
    Ok(of)
}

/// A mount of `fd`'s session at `target`: what `fuse_fill_super` does with the fd,
/// the session's INIT queued. A fd that is no `/dev/fuse` or is already some mount's
/// is EINVAL, as there. If the mount then fails, the caller aborts the session.
pub fn attach(vfs: &Vfs, call: &Call, fd: i32, target: &str) -> Result<Arc<Conn>, i32> {
    let of = dev_file(vfs, call, fd)?;
    let dev = of.file().as_any().and_then(|a| a.downcast_ref::<DevFile>()).expect("checked");
    let conn = Conn::new(target)?;
    dev.attach(&conn)?;
    conn.send_init()?;
    Ok(conn)
}

impl File for DevFile {
    fn read(&self, _of: &OpenFile, call: &Call, _pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        // `fuse_get_dev`: no session before a mount attaches one.
        let conn = self.conn.get().ok_or(err(libc::EPERM))?;
        loop {
            match conn.take(out.len()) {
                Err(errno) => return Err(err(errno)),
                Ok(Some(req)) => {
                    out[..req.len()].copy_from_slice(&req);
                    return Ok(req.len());
                }
                Ok(None) if self.nonblock => return Err(err(libc::EAGAIN)),
                Ok(None) => {}
            }
            // Idle: the daemon's readers sit here for the life of the mount.
            if matches!(call.wait(None, Some(conn.wake.as_raw_fd())), Wait::Cancelled) {
                return Err(err(libc::EINTR));
            }
        }
    }

    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        let mut pending = self.pending.lock().expect("fuse write");
        if pending.len() + data.len() > MAX_REPLY {
            return Err(err(libc::EINVAL));
        }
        pending.extend_from_slice(data);
        Ok(data.len())
    }

    fn write_done(&self, _of: &OpenFile, _call: &Call, result: i64) -> i64 {
        let msg = std::mem::take(&mut *self.pending.lock().expect("fuse write"));
        if result < 0 {
            return result;
        }
        let Some(conn) = self.conn.get() else { return err(libc::EPERM) };
        match conn.reply(&msg) {
            Ok(n) => n as i64,
            Err(errno) => err(errno),
        }
    }

    fn write_keeps_offset(&self) -> bool {
        true
    }

    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        if cmd != FUSE_DEV_IOC_CLONE {
            return err(libc::ENOTTY);
        }
        // `fuse_dev_ioctl_clone`: this fd joins the session of the fd at `arg`.
        let mut raw = [0u8; 4];
        if let Err(e) = call.read_mem(arg, &mut raw) {
            return e;
        }
        let old = match dev_file(&self.vfs, call, i32::from_ne_bytes(raw)) {
            Ok(of) => of,
            Err(errno) => return err(errno),
        };
        let conn = old.file().as_any().and_then(|a| a.downcast_ref::<DevFile>()).and_then(|d| d.conn.get().cloned());
        let Some(conn) = conn else { return err(libc::EINVAL) };
        match self.attach(&conn) {
            Ok(()) => 0,
            Err(errno) => err(errno),
        }
    }

    fn on_last_close(&self) {
        // `fuse_dev_release`: the last of the daemon's fds ends the session.
        if let Some(conn) = self.conn.get() {
            let last = {
                let mut st = conn.lock();
                st.files -= 1;
                st.files == 0
            };
            if last {
                conn.abort();
            }
        }
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

/// `/dev/fuse` as ueventd leaves it: `crw-rw-rw- root root 10,229`.
pub fn register(vfs: &Arc<Vfs>) {
    let attrs = NodeAttrs {
        path: "/dev/fuse".into(),
        link: None,
        mode: libc::S_IFCHR | 0o666,
        rdev: mkdev(MISC_MAJOR, FUSE_MINOR),
        uid: 0,
        gid: 0,
        flags: NODE_F_SYNC,
        dev: crate::storage::DEVTMPFS_DEV,
        // 0x100 + minor, as the other misc nodes (`storage.rs`, `control_node`).
        ino: 0x100 + u64::from(FUSE_MINOR),
        size: 0,
    };
    let weak = Arc::downgrade(vfs);
    let open = move |flags: u32| -> Result<Arc<dyn File>, i64> {
        let vfs = weak.upgrade().ok_or(err(libc::ENODEV))?;
        Ok(Arc::new(DevFile {
            conn: OnceLock::new(),
            nonblock: flags & libc::O_NONBLOCK as u32 != 0,
            vfs,
            pending: Mutex::new(Vec::new()),
        }))
    };
    vfs.register(&attrs, Arc::new(open)).expect("fuse node");
}

// ---------------------------------------------------------------------------------
// M7-07 (docs/12 §8.3): MediaStore stays right about files written by path.
//
// The data plane never meets the daemon, so MediaProvider does not see a file an app
// writes, renames or removes through the FUSE view by path. The shim tells this service
// (`NR_MEDIA_NOTE`, the host path) when such a file is opened for writing, truncated,
// made, renamed or removed through a FUSE row; the path waits in a debounce queue
// (`appos_proto::media`) until it has been quiet for `QUIET_MS` and the file's mtime as
// long, at most `MAX_AGE_MS`; then the guest agent is told to `scan` it if it exists or
// `delete` it if it does not, by its path below the volume (`0/Download/x.jpg`). A path
// the agent's wire cannot carry is scanned as its nearest ancestor that it can. The queue
// overflowing, the agent's first hello after the first FUSE mount, and a hello after
// notifications were lost for want of an agent: `scan-all`. With no agent there is no
// one to tell: notifications are dropped (counted), file operations never wait.
// Everything here comes from guest processes: a path the service does not know as below
// a FUSE lower is refused, the queue is bounded, and only the agent wire's own checked
// encodings leave.

use appos_proto::agent::{encode_host, media_path_fallback, HostMsg};
use appos_proto::media::{settled, Debounce, QUIET_MS};
use std::sync::Condvar;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The longest host path a note may carry.
const NOTE_MAX: usize = 4096;

/// How the agent's connection takes a frame: whole, after whatever it already has.
pub type AgentSend = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

#[derive(Default)]
struct MediaState {
    /// Host directories FUSE mounts are views of.
    lowers: Vec<String>,
    queue: Debounce,
    /// The agent connection that said hello, by its bridge serial.
    agent: Option<(u64, AgentSend)>,
    /// A scan-all has gone to an agent since the first FUSE mount.
    full_done: bool,
    /// Notifications were dropped with no agent to take them.
    lost: bool,
    flusher: bool,
    sent: u64,
    dropped: u64,
    /// Notes refused for a path below no FUSE lower.
    refused: u64,
}

pub struct Media {
    state: Mutex<MediaState>,
    wake: Condvar,
    epoch: Instant,
}

/// The service's one: an instance is one process.
pub fn media() -> &'static Arc<Media> {
    static MEDIA: OnceLock<Arc<Media>> = OnceLock::new();
    MEDIA.get_or_init(|| Arc::new(Media::new()))
}

/// What one due path becomes.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Send(HostMsg),
    /// Still being written: back in the queue.
    Wait,
    Skip,
}

/// `rel` below the volume, its host file's state now: what to tell the agent.
/// `mtime_ms` is None when the file is gone.
pub fn verdict(rel: &str, mtime_ms: Option<u64>, now_ms: u64, forced: bool) -> Verdict {
    let Some(path) = media_path_fallback(rel) else { return Verdict::Skip };
    if path != rel {
        // Only an ancestor can be named: scanning it reconciles what is below.
        return Verdict::Send(HostMsg::Scan { path });
    }
    match mtime_ms {
        None => Verdict::Send(HostMsg::Delete { path }),
        Some(m) if !forced && !settled(m, now_ms, QUIET_MS) => Verdict::Wait,
        Some(_) => Verdict::Send(HostMsg::Scan { path }),
    }
}

/// The path below `lower` of `host`, if it is below it (not the lower itself).
pub fn below<'a>(lower: &str, host: &'a str) -> Option<&'a str> {
    let lower = lower.trim_end_matches('/');
    host.strip_prefix(lower)?.strip_prefix('/').filter(|rel| !rel.is_empty())
}

fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn mtime_ms(host: &str) -> Option<u64> {
    let meta = std::fs::symlink_metadata(host).ok()?;
    Some(meta.modified().ok()?.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64))
}

impl Media {
    fn new() -> Media {
        Media { state: Mutex::new(MediaState::default()), wake: Condvar::new(), epoch: Instant::now() }
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MediaState> {
        self.state.lock().expect("media")
    }

    /// A FUSE mount of `dir` (storage.rs, `mount_fuse`): notes below it are taken.
    pub fn add_lower(self: &Arc<Self>, dir: &str) {
        let mut st = self.lock();
        if !st.lowers.iter().any(|d| d == dir) {
            st.lowers.push(dir.to_owned());
        }
        if !st.flusher {
            st.flusher = true;
            let me = self.clone();
            if std::thread::Builder::new().name("media".into()).spawn(move || me.flush_loop()).is_err() {
                st.flusher = false;
            }
        }
    }

    /// `NR_MEDIA_NOTE`: a guest changed `host` through a FUSE view.
    pub fn note(&self, host: &str) -> i64 {
        if host.len() > NOTE_MAX {
            return err(libc::EINVAL);
        }
        let mut st = self.lock();
        if !st.lowers.iter().any(|lower| below(lower, host).is_some()) {
            st.refused += 1;
            if st.refused.is_power_of_two() {
                eprintln!("appos-kernel: media: {} notes below no FUSE lower", st.refused);
            }
            return err(libc::EINVAL);
        }
        let now = self.now();
        st.queue.touch(host, now);
        drop(st);
        self.wake.notify_one();
        0
    }

    /// An agent connection said hello (ctl.rs): it gets what follows.
    pub fn agent_hello(&self, serial: u64, send: AgentSend) {
        let mut st = self.lock();
        let full = !st.lowers.is_empty() && (!st.full_done || st.lost);
        if full {
            if send(&encode_host(&HostMsg::ScanAll).expect("scan-all")) {
                st.full_done = true;
                st.lost = false;
                st.sent += 1;
            }
        }
        st.agent = Some((serial, send));
    }

    /// That connection ended.
    pub fn agent_gone(&self, serial: u64) {
        let mut st = self.lock();
        if st.agent.as_ref().is_some_and(|(s, _)| *s == serial) {
            st.agent = None;
        }
    }

    fn send(st: &mut MediaState, m: &HostMsg) {
        let Some(frame) = encode_host(m) else { return };
        let ok = st.agent.as_ref().is_some_and(|(_, send)| send(&frame));
        if ok {
            st.sent += 1;
        } else {
            st.agent = None;
            st.dropped += 1;
            st.lost = true;
        }
    }

    fn flush_loop(self: Arc<Self>) {
        let mut st = self.lock();
        loop {
            let now = self.now();
            let wait = match st.queue.next_deadline() {
                None => Duration::from_secs(3600),
                Some(at) => Duration::from_millis(at.saturating_sub(now)),
            };
            if !wait.is_zero() {
                st = self.wake.wait_timeout(st, wait).expect("media").0;
                continue;
            }
            if st.queue.take_overflow() {
                Self::send(&mut st, &HostMsg::ScanAll);
                eprintln!("appos-kernel: media: queue full, scan-all");
                continue;
            }
            let due = st.queue.due(now);
            let lowers = st.lowers.clone();
            drop(st);
            // The files are looked at without the lock: notes keep coming meanwhile.
            let wall = wall_ms();
            let mut out = Vec::new();
            for d in due {
                let Some(rel) = lowers.iter().find_map(|l| below(l, &d.path)) else { continue };
                out.push((d.path.clone(), d.first_ms, verdict(rel, mtime_ms(&d.path), wall, d.forced)));
            }
            st = self.lock();
            let (sent, dropped) = (st.sent, st.dropped);
            let mut waiting = 0;
            for (host, first, v) in out {
                match v {
                    Verdict::Send(m) => Self::send(&mut st, &m),
                    Verdict::Wait => {
                        waiting += 1;
                        let now = self.now();
                        st.queue.requeue(&host, first, now);
                    }
                    Verdict::Skip => {}
                }
            }
            // One line a batch, counts only: the paths are the guest's.
            eprintln!("appos-kernel: media: sent {} dropped {} waiting {waiting} (agent {})",
                st.sent - sent, st.dropped - dropped, if st.agent.is_some() { "linked" } else { "none" });
        }
    }

    /// Sent and dropped notifications, for tests and the console.
    pub fn counts(&self) -> (u64, u64) {
        let st = self.lock();
        (st.sent, st.dropped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VOLD: &str = "fd=7,rootmode=40000,allow_other,user_id=0,group_id=0,";

    #[test]
    fn vold_options() {
        let o = MountOpts::parse(VOLD).unwrap();
        assert_eq!((o.fd, o.rootmode, o.user_id, o.group_id), (7, 0o40000, 0, 0));
        assert!(o.allow_other && !o.default_permissions);
        assert_eq!(o.shown(), ",user_id=0,group_id=0,allow_other");
    }

    #[test]
    fn options_refused() {
        assert_eq!(MountOpts::parse("rootmode=40000,user_id=0,group_id=0"), Err(libc::EINVAL));
        assert_eq!(MountOpts::parse("fd=3,rootmode=100000,user_id=0,group_id=0"), Err(libc::EINVAL));
        assert_eq!(MountOpts::parse("fd=3,rootmode=40000,user_id=0,group_id=0,bogus"), Err(libc::EINVAL));
        assert_eq!(MountOpts::parse("fd=x,rootmode=40000,user_id=0,group_id=0"), Err(libc::EINVAL));
        let ctx = "fd=3,rootmode=40000,user_id=0,group_id=0,context=\"u:object_r:a:s0:c1,c2\"";
        assert_eq!(MountOpts::parse(ctx).unwrap().fd, 3);
    }

    fn reply(unique: u64, error: i32, body: &[u8]) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&((OUT_HEADER + body.len()) as u32).to_le_bytes());
        m.extend_from_slice(&error.to_le_bytes());
        m.extend_from_slice(&unique.to_le_bytes());
        m.extend_from_slice(body);
        m
    }

    fn init_out(minor: u32, flags: u32, max_write: u32) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(&7u32.to_le_bytes());
        b[4..8].copy_from_slice(&minor.to_le_bytes());
        b[12..16].copy_from_slice(&flags.to_le_bytes());
        b[20..24].copy_from_slice(&max_write.to_le_bytes());
        b[28..30].copy_from_slice(&32u16.to_le_bytes());
        b
    }

    #[test]
    fn init_handshake_then_idle() {
        let c = Conn::new("/mnt/user/0/emulated").unwrap();
        c.send_init().unwrap();
        assert_eq!(c.take(4096), Err(libc::EINVAL));
        let req = c.take(MIN_READ_BUFFER).unwrap().unwrap();
        assert_eq!(req.len(), IN_HEADER + INIT_IN);
        assert_eq!(u32::from_le_bytes(req[0..4].try_into().unwrap()) as usize, req.len());
        assert_eq!(u32::from_le_bytes(req[4..8].try_into().unwrap()), FUSE_INIT);
        let unique = u64::from_le_bytes(req[8..16].try_into().unwrap());
        assert_eq!(unique, 2);
        assert_eq!(u32::from_le_bytes(req[44..48].try_into().unwrap()), KERNEL_MINOR_VERSION);
        assert_eq!(c.take(MIN_READ_BUFFER), Ok(None));
        // A reply to nothing, a short one, a notification.
        assert_eq!(c.reply(&reply(4, 0, &[])), Err(libc::ENOENT));
        assert_eq!(c.reply(&reply(unique, 0, &[])[..12]), Err(libc::EINVAL));
        assert_eq!(c.reply(&reply(0, FUSE_NOTIFY_INVAL_ENTRY, &[0; 16])), Err(libc::ENOENT));
        let ok = reply(unique, 0, &init_out(38, INIT_FLAGS | (1 << 31), 128 * 1024));
        assert_eq!(c.reply(&ok), Ok(ok.len()));
        let Phase::Ready(n) = c.phase() else { panic!("{:?}", c.phase()) };
        assert_eq!((n.minor, n.flags, n.max_write, n.max_pages), (38, INIT_FLAGS, 128 * 1024, 32));
        // After INIT the daemon reads with max_write and more: what the VFS passes is
        // capped at 1 MiB, and that must still be a read (Pixel 5 run1).
        assert_eq!(c.take(1 << 20), Ok(None));
        assert_eq!(c.take(MIN_READ_BUFFER), Ok(None));
        assert_eq!(c.reply(&ok), Err(libc::ENOENT));
        c.abort();
        assert_eq!(c.take(1 << 20), Err(libc::ENODEV));
        assert_eq!(c.reply(&ok), Err(libc::ENODEV));
    }

    #[test]
    fn init_refused() {
        let c = Conn::new("/x").unwrap();
        let unique = c.send_init().unwrap();
        c.take(MIN_READ_BUFFER).unwrap().unwrap();
        c.reply(&reply(unique, -libc::EIO, &[])).unwrap();
        assert_eq!(c.phase(), Phase::Refused(libc::EIO));
        assert_eq!(init_reply(0, &init_out(38, 0, 0)[..4]), Err(libc::EPROTO));
        let mut v6 = init_out(38, 0, 0);
        v6[0..4].copy_from_slice(&6u32.to_le_bytes());
        assert_eq!(init_reply(0, &v6), Err(libc::EPROTO));
        assert_eq!(init_reply(0, &init_out(4, 0, 0)).unwrap().max_write, 4096);
    }

    #[test]
    fn wake_level_follows_queue() {
        let c = Conn::new("/x").unwrap();
        let readable = |c: &Conn| {
            let mut p = libc::pollfd { fd: c.wake.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            unsafe { libc::poll(&mut p, 1, 0) == 1 }
        };
        assert!(!readable(&c));
        c.send_init().unwrap();
        assert!(readable(&c));
        c.take(MIN_READ_BUFFER).unwrap().unwrap();
        assert!(!readable(&c));
        c.abort();
        assert!(readable(&c));
    }

    // M7-07: media notifications.
    #[test]
    fn media_below_and_verdict() {
        assert_eq!(below("/a/data/media", "/a/data/media/0/Download/x"), Some("0/Download/x"));
        assert_eq!(below("/a/data/media/", "/a/data/media/0"), Some("0"));
        assert_eq!(below("/a/data/media", "/a/data/media"), None);
        assert_eq!(below("/a/data/media", "/a/data/media/"), None);
        assert_eq!(below("/a/data/media", "/a/data/mediax/0"), None);
        assert_eq!(below("/a/data/media", "/a/data/0"), None);
        let scan = |p: &str| Verdict::Send(HostMsg::Scan { path: p.into() });
        assert_eq!(verdict("0/Download/x", Some(1000), 2000, false), scan("0/Download/x"));
        assert_eq!(verdict("0/Download/x", Some(1500), 2000, false), Verdict::Wait);
        assert_eq!(verdict("0/Download/x", Some(1500), 2000, true), scan("0/Download/x"));
        assert_eq!(verdict("0/Download/x", Some(9000), 2000, false), Verdict::Wait);
        assert_eq!(verdict("0/Download/x", None, 2000, false), Verdict::Send(HostMsg::Delete { path: "0/Download/x".into() }));
        // A name the wire cannot carry: its parent is scanned, there or gone.
        assert_eq!(verdict("0/Download/a\"b", None, 2000, false), scan("0/Download"));
        assert_eq!(verdict("0/Download/a\"b", Some(1999), 2000, false), scan("0/Download"));
        assert_eq!(verdict("x/Download", Some(0), 2000, false), Verdict::Skip);
        assert_eq!(verdict("0/a\\b", Some(0), 2000, false), Verdict::Skip);
    }

    #[test]
    fn media_notes_reach_the_agent() {
        use std::sync::atomic::AtomicUsize;
        let m = Arc::new(Media::new());
        assert_eq!(m.note("/l/media/0/x"), err(libc::EINVAL));
        m.lock().lowers.push("/l/media".into());
        assert_eq!(m.note("/l/media/0/x"), 0);
        assert_eq!(m.note("/l/other/0/x"), err(libc::EINVAL));
        assert_eq!(m.note(&format!("/l/media/0/{}", "a".repeat(NOTE_MAX))), err(libc::EINVAL));
        let frames = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let (f, c) = (frames.clone(), calls.clone());
        m.agent_hello(1, Arc::new(move |b: &[u8]| { c.fetch_add(1, Ordering::Relaxed); f.lock().unwrap().push(b.to_vec()); true }));
        // The first hello after a FUSE mount: one scan-all.
        assert_eq!(frames.lock().unwrap().clone(), vec![encode_host(&HostMsg::ScanAll).unwrap()]);
        m.agent_hello(2, Arc::new(|_: &[u8]| true));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        m.agent_gone(1);
        assert!(m.lock().agent.is_some());
        m.agent_gone(2);
        assert!(m.lock().agent.is_none());
        // Nobody to tell: dropped, and the next hello rescans.
        Media::send(&mut m.lock(), &HostMsg::Scan { path: "0/x".into() });
        assert_eq!(m.counts(), (1, 1));
        let (f, c) = (frames.clone(), calls.clone());
        m.agent_hello(3, Arc::new(move |b: &[u8]| { c.fetch_add(1, Ordering::Relaxed); f.lock().unwrap().push(b.to_vec()); true }));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        // A connection that cannot take a frame is let go.
        m.agent_hello(4, Arc::new(|_: &[u8]| false));
        Media::send(&mut m.lock(), &HostMsg::Scan { path: "0/x".into() });
        assert!(m.lock().agent.is_none());
    }
}
