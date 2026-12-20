//! Virtual fds: what stands behind a guest's placeholder. `loader/shim/proto.h` has
//! the model, `loader/shim/vfd.c` the guest half.
//!
//! A card that adds a device or pseudo-file implements `Node` and `File` and calls
//! `Vfs::register`. A `File` is one open file: the kernel shares it across dup and
//! fork exactly as far as it shares the placeholder, so per-open state and the file
//! offset need no per-process table.
//!
//! Without `NODE_F_SYNC` the placeholder is the data path. Guest `write` arrives at
//! `on_stream`, what `OpenFile::send` sends is what guest `read` returns, and neither
//! traps, so a failed write cannot be reported. Any later call on the same open file
//! sees the bytes written before it. With `NODE_F_SYNC`, `read` and `write` are
//! forwarded calls that answer, and the guest fd is in the trapped band.

use crate::channel::Call;
use crate::identity;
use crate::instance::Epoll;
use crate::net::Sock;
use crate::objtable::{Backing, ObjId, ObjTable};
use crate::shm::{NodeAttrs, NsRow, Shm, ShmError, VSlot, Views};
use appos_proto::*;
use std::collections::HashMap;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread;

const MAX_OBJECTS: usize = SHM_SLOT_CAP - 1;
const STREAM_CHUNK: usize = 4096;
/// `read`/`write` move at most this much per round with the guest.
const RW_CHUNK: usize = 1024 * 1024;
const MAX_RW: u64 = 0x7fff_f000;
const MAX_IOV: usize = 1024;
const PAGE: u64 = 4096;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

pub struct MmapReq {
    pub len: u64,
    pub prot: i32,
    pub flags: i32,
    pub off: u64,
}

/// What the shim maps in the guest's place: `fd` at `off`, usually a memfd.
pub struct Mapping {
    pub fd: OwnedFd,
    pub off: u64,
    pub prot: i32,
    pub flags: i32,
    /// The object needs to know where it landed: `File::mapped` gets the address.
    pub notify: bool,
    /// Apply MADV_DONTFORK so a fork does not inherit the mapping: `loader/shim/proto.h`.
    pub dontfork: bool,
}

/// One open file. Methods run on the channel thread of the calling guest thread, and
/// may block through `Call::wait`; `on_stream` runs wherever bytes were noticed, so it
/// must not block.
pub trait File: Send + Sync {
    /// The open file this object became, for reaching it from outside any call. Only
    /// a weak reference may be kept: the open file owns the object.
    fn attached(&self, _of: Weak<OpenFile>) {}
    fn ioctl(&self, _of: &OpenFile, _call: &Call, _cmd: u64, _arg: u64) -> i64 {
        err(libc::ENOTTY)
    }
    /// `pos` is the file offset or the caller's own; a short count is a short read.
    fn read(&self, _of: &OpenFile, _call: &Call, _pos: u64, _out: &mut [u8]) -> Result<usize, i64> {
        Err(err(libc::EINVAL))
    }
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, _data: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EINVAL))
    }
    /// One guest write or writev is over, with `result` what it comes to: the bytes
    /// `write` took, or its error. A file that acts on a whole write, as the kernel's
    /// do on one `write_iter`, does it here, zero-length writes included. What this
    /// returns is the guest's result.
    fn write_done(&self, _of: &OpenFile, _call: &Call, result: i64) -> i64 {
        result
    }
    /// A write that leaves the file offset where it was, as the kernel's files that
    /// never touch `*ppos` do: a transaction file's answer is read from offset 0.
    fn write_keeps_offset(&self) -> bool {
        false
    }
    fn size(&self) -> u64 {
        0
    }
    fn mmap(&self, _of: &OpenFile, _call: &Call, _req: &MmapReq) -> Result<Mapping, i64> {
        Err(err(libc::ENODEV))
    }
    fn mapped(&self, _addr: u64) {}
    /// One `getdents64` into guest memory. `pos` is the file offset, held for the call.
    fn getdents(
        &self,
        _of: &OpenFile,
        _call: &Call,
        _pos: &mut u64,
        _addr: u64,
        _size: u64,
    ) -> i64 {
        err(libc::ENOTDIR)
    }
    fn on_stream(&self, _of: &OpenFile, _data: &[u8]) {}
    /// The last guest reference is gone. Called exactly once.
    fn on_last_close(&self) {}
    /// For a module that must know its own files among a guest's fds, as bpf(2) does with
    /// the fds in its attr (M3-01): `Vfs::file_by_key`, then downcast.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

pub trait Node: Send + Sync {
    fn open(&self, flags: u32) -> Result<Arc<dyn File>, i64>;
    /// For a device that remembers who opened it.
    fn open_by(&self, _call: &Call, flags: u32) -> Result<Arc<dyn File>, i64> {
        self.open(flags)
    }
    /// Whether `VFD_OPEN` checks the node's mode first. A node no path reaches, whose
    /// opens only a call hands out after its own checks, says no: a bpf object's anon
    /// inode, which any process that got the object may hold (M3-01).
    fn mode_checked(&self) -> bool {
        true
    }
}

impl<F> Node for F
where
    F: Fn(u32) -> Result<Arc<dyn File>, i64> + Send + Sync,
{
    fn open(&self, flags: u32) -> Result<Arc<dyn File>, i64> {
        self(flags)
    }
}

pub struct OpenFile {
    id: OnceLock<ObjId>,
    key: (u64, u64),
    flags: u32,
    file: Arc<dyn File>,
    /// None for an object adopted by inode, which has no socket behind it.
    peer: Option<Sock>,
    pos: Mutex<u64>,
    /// Serialize a whole write/writev including its write_done commit.
    writing: Mutex<()>,
    pump: Mutex<()>,
    /// Held across the end of the object, so `Vfs::settle` returns after it, whoever
    /// noticed the EOF first.
    ending: Mutex<()>,
    done: AtomicBool,
    #[cfg(feature = "debug-switches")]
    seen: AtomicU64,
    raised: AtomicBool,
}

enum Pumped {
    Idle,
    Eof,
}

impl OpenFile {
    pub fn file(&self) -> &Arc<dyn File> {
        &self.file
    }

    pub fn access(&self) -> i32 {
        self.flags as i32 & libc::O_ACCMODE
    }

    /// Bytes the guest has written to the placeholder so far.
    #[cfg(feature = "debug-switches")]
    pub fn seen(&self) -> u64 {
        self.seen.load(Ordering::Relaxed)
    }

    /// Bytes for guest `read`. Never blocks: on a full socket the rest is lost, and
    /// the count says so.
    pub fn send(&self, data: &[u8]) -> usize {
        self.peer.as_ref().map_or(0, |peer| peer.try_send(data).unwrap_or(0))
    }

    /// The service's end of the placeholder, for a device that waits for room on it
    /// (EPOLLOUT) itself: a pipe whose host has more than the socket holds (M3-05).
    pub fn peer_raw(&self) -> Option<RawFd> {
        self.peer.as_ref().map(Sock::raw)
    }

    /// Guest reads see EOF once what was sent is read; its writes still arrive. A
    /// refused or finished pipe (M3-05).
    pub fn hang_up(&self) {
        if let Some(peer) = &self.peer {
            let _ = peer.shutdown_write();
        }
    }

    /// Make the placeholder readable for poll, for a device whose readiness is not
    /// bytes. Idempotent, like the level it stands for.
    pub fn raise(&self) {
        if !self.raised.swap(true, Ordering::AcqRel) && self.send(b"!") == 0 {
            self.raised.store(false, Ordering::Release);
        }
    }

    /// Take the level down. Only a call can: the byte is on the guest's side.
    pub fn lower(&self, call: &Call) {
        if self.raised.swap(false, Ordering::AcqRel) {
            call.reply_drain(1);
        }
    }

    fn pump(&self) -> Pumped {
        let Some(peer) = &self.peer else {
            return Pumped::Idle;
        };
        // Taken across the callback, so one open file's bytes stay in order.
        let _order = self.pump.lock().expect("stream order");
        let mut buf = [0u8; STREAM_CHUNK];
        loop {
            match peer.try_recv(&mut buf) {
                Ok(Some(0)) => return Pumped::Eof,
                Ok(Some(n)) => {
                    #[cfg(feature = "debug-switches")]
                    self.seen.fetch_add(n as u64, Ordering::Relaxed);
                    self.file.on_stream(self, &buf[..n]);
                }
                Ok(None) => return Pumped::Idle,
                // The peer is ours and alive, so this is the guest end being gone.
                Err(_) => return Pumped::Eof,
            }
        }
    }
}

struct Inner {
    objects: ObjTable<Arc<OpenFile>>,
    nodes: HashMap<u32, Arc<dyn Node>>,
    metadata: HashMap<u32, NodeAttrs>,
    /// `security.selinux` a guest set on a node (M3-14).
    labels: HashMap<u32, Vec<u8>>,
    peers: HashMap<RawFd, Arc<OpenFile>>,
    /// Last-close counts for dead refs, under `--test-ops` only: it grows forever.
    #[cfg(feature = "debug-switches")]
    closes: Option<HashMap<i64, u64>>,
}

pub struct Vfs {
    shm: Shm<'static>,
    views: Views<'static>,
    shm_fd: OwnedFd,
    inner: Mutex<Inner>,
    epoll: Epoll,
    #[cfg(feature = "debug-switches")]
    closes_all: AtomicU64,
}

fn shared_region() -> io::Result<(OwnedFd, Shm<'static>, Views<'static>)> {
    let name = c"appos-shm";
    // MFD_CLOEXEC. The libc wrapper needs API 30 headers on some targets, the call doesn't.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 1 as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    if unsafe { libc::ftruncate(fd.as_raw_fd(), SHM_SIZE as libc::off_t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            SHM_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    if map == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // Page-aligned, SHM_SIZE long, zero-filled and never unmapped. Guests only read.
    let words = unsafe { std::slice::from_raw_parts(map as *const AtomicU64, SHM_SIZE / 8) };
    let (tables, views) = words.split_at(Shm::WORDS);
    Ok((fd, Shm::new(tables), Views::new(views)))
}

impl Vfs {
    pub fn new(_keep_closes: bool) -> io::Result<Arc<Vfs>> {
        let (shm_fd, shm, views) = shared_region()?;
        let vfs = Arc::new(Vfs {
            shm,
            views,
            shm_fd,
            inner: Mutex::new(Inner {
                objects: ObjTable::new(MAX_OBJECTS),
                nodes: HashMap::new(),
                metadata: HashMap::new(),
                labels: HashMap::new(),
                peers: HashMap::new(),
                #[cfg(feature = "debug-switches")]
                closes: _keep_closes.then(HashMap::new),
            }),
            epoll: Epoll::new()?,
            #[cfg(feature = "debug-switches")]
            closes_all: AtomicU64::new(0),
        });
        let reactor = vfs.clone();
        thread::Builder::new()
            .name("vfs-reactor".into())
            .spawn(move || reactor.react())
            .map(|_| ())?;
        Ok(vfs)
    }

    pub fn shm_fd(&self) -> BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.shm_fd.as_fd()
    }

    pub fn register(&self, attrs: &NodeAttrs, node: Arc<dyn Node>) -> Result<u32, ShmError> {
        let mut inner = self.inner.lock().expect("vfs");
        let id = self.shm.node_insert(attrs)?;
        inner.nodes.insert(id, node);
        Ok(id)
    }

    /// For nodes that come and go. Files open on the node keep working, though `fstat`
    /// of them no longer has anything to project, so a device removes a node only once
    /// its opens are gone.
    pub fn unregister(&self, node: u32) {
        let mut inner = self.inner.lock().expect("vfs");
        inner.nodes.remove(&node);
        inner.metadata.remove(&node);
        inner.labels.remove(&node);
        let _ = self.shm.node_remove(node);
    }

    /// What a namespace shows now. `loader/shim/proto.h`, Views.
    pub fn publish_ns(&self, slot: usize, inode: u64, rows: &[NsRow]) -> Result<(), ShmError> {
        self.views.publish(slot, inode, rows)
    }

    pub fn publish_index(&self, bytes: &[u8], store: &str) -> Result<(), ShmError> {
        self.views.write_index(bytes)?;
        let _inner = self.inner.lock().expect("vfs");
        self.shm.set_store(store)
    }

    pub fn set_image(&self) {
        let _inner = self.inner.lock().expect("vfs");
        self.shm.set_image();
    }

    pub fn node_by_rdev(&self, rdev: u32) -> Option<u32> {
        self.shm.node_by_rdev(rdev)
    }

    /// Close is the kernel's business and EOF reaches the reactor when it gets there,
    /// but a guest that closed a device and then asks about it must get the answer that
    /// comes after its close. An ended object has run `on_last_close` when this returns.
    pub fn settle(&self, of: &Arc<OpenFile>) {
        if matches!(of.pump(), Pumped::Eof) {
            self.finish(of);
        }
    }

    /// What the next guest `stat` shows as the size.
    pub fn set_size(&self, node: u32, size: u64) {
        let _inner = self.inner.lock().expect("vfs");
        let _ = self.shm.node_set_size(node, size);
    }

    pub fn node_id(&self, path: &str) -> Option<u32> {
        self.shm.node_find(path)
    }

    fn react(self: Arc<Self>) {
        loop {
            let ready = match self.epoll.wait() {
                Ok(ready) => ready,
                Err(error) => {
                    eprintln!("appos-kernel: vfs reactor: {error}");
                    return;
                }
            };
            for fd in ready {
                // A fd closed earlier in this batch may be back as another object.
                // Pumping that one is harmless.
                let of = self.inner.lock().expect("vfs").peers.get(&fd).cloned();
                if let Some(of) = of {
                    if matches!(of.pump(), Pumped::Eof) {
                        self.finish(&of);
                    }
                }
            }
        }
    }

    /// End an object. The first caller wins, so a key reuse racing the real EOF still
    /// notifies once.
    fn finish(&self, of: &Arc<OpenFile>) {
        let _ending = of.ending.lock().expect("object end");
        if of.done.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(&id) = of.id.get() else { return };
        {
            let mut inner = self.inner.lock().expect("vfs");
            inner.objects.remove(id);
            self.shm.slot_remove(of.key.0, of.key.1, id.id, id.gen);
            if let Some(peer) = &of.peer {
                inner.peers.remove(&peer.raw());
                let _ = self.epoll.remove(peer.raw());
            }
            #[cfg(feature = "debug-switches")]
            if let Some(closes) = &mut inner.closes {
                *closes.entry(id.to_ref()).or_insert(0) += 1;
            }
        }
        #[cfg(feature = "debug-switches")]
        self.closes_all.fetch_add(1, Ordering::Relaxed);
        of.file.on_last_close();
    }

    fn insert(&self, of: Arc<OpenFile>, node: u32) -> i64 {
        let (dev, ino) = of.key;
        let backing = Backing::Inode { dev, ino };
        let mut inner = self.inner.lock().expect("vfs");
        let Ok((id, displaced)) = inner.objects.insert(node, backing, of.clone()) else {
            return err(libc::ENFILE);
        };
        let _ = of.id.set(id);
        let slot = VSlot {
            dev,
            ino,
            id: id.id,
            gen: id.gen,
            node,
            flags: of.flags & libc::O_ACCMODE as u32,
        };
        let mut failed = self.shm.slot_insert(slot).is_err();
        if !failed {
            if let Some(peer) = &of.peer {
                failed = self.epoll.add(peer.raw()).is_err();
                if failed {
                    self.shm.slot_remove(dev, ino, id.id, id.gen);
                } else {
                    inner.peers.insert(peer.raw(), of.clone());
                }
            }
        }
        if failed {
            inner.objects.remove(id);
        }
        drop(inner);
        // Its inode is back, so every reference is gone and only its EOF is late.
        if let Some((_, old)) = displaced {
            self.finish(&old);
        }
        if failed {
            err(libc::ENFILE)
        } else {
            id.to_ref()
        }
    }

    fn make(
        &self,
        key: (u64, u64),
        flags: u32,
        file: Arc<dyn File>,
        peer: Option<Sock>,
    ) -> Arc<OpenFile> {
        Arc::new(OpenFile {
            id: OnceLock::new(),
            key,
            flags,
            file,
            peer,
            pos: Mutex::new(0),
            writing: Mutex::new(()),
            pump: Mutex::new(()),
            ending: Mutex::new(()),
            done: AtomicBool::new(false),
            #[cfg(feature = "debug-switches")]
            seen: AtomicU64::new(0),
            raised: AtomicBool::new(false),
        })
    }

    fn attrs(&self, node: u32) -> Option<NodeAttrs> {
        self.inner
            .lock()
            .expect("vfs")
            .metadata
            .get(&node)
            .cloned()
            .or_else(|| self.shm.node_get(node))
    }

    fn node_allows(&self, call: &Call, attrs: &NodeAttrs, want: u32, effective: bool) -> bool {
        if attrs.flags & NODE_F_SYSCTL != 0 {
            crate::sysctl::allows(call, attrs.mode, want)
        } else {
            identity::node_allows(call, attrs.uid, attrs.gid, attrs.mode, want, effective)
        }
    }

    /// The same guest metadata overlay as host-backed files, kept here for nodes
    /// which have no inode/xattr. Node IDs and existing open references stay stable.
    fn metadata(&self, call: &Call) -> i64 {
        let [node, op, value, group, ..] = call.args;
        if op == 3 || op == 4 {
            return self.label(call, node as u32, op == 4, value as u64, group as u64);
        }
        let me = identity::caller(call);
        let mut inner = self.inner.lock().expect("vfs");
        let Some(mut attrs) = inner
            .metadata
            .get(&(node as u32))
            .cloned()
            .or_else(|| self.shm.node_get(node as u32))
        else {
            return err(libc::ENOENT);
        };
        if attrs.flags & NODE_F_META == 0 {
            return err(libc::EPERM);
        }
        match op {
            0 => {}
            1 => {
                if me.fsuid != attrs.uid && !me.capable(crate::cred::CAP_FOWNER) {
                    return err(libc::EPERM);
                }
                attrs.mode = (attrs.mode & libc::S_IFMT) | (value as u32 & 0o7777);
            }
            2 => {
                let uid = value as u32;
                let gid = group as u32;
                if !me.capable(crate::cred::CAP_CHOWN) {
                    if uid != u32::MAX && uid != attrs.uid {
                        return err(libc::EPERM);
                    }
                    if gid != u32::MAX
                        && gid != attrs.gid
                        && (me.fsuid != attrs.uid || (me.fsgid != gid && !me.groups.contains(&gid)))
                    {
                        return err(libc::EPERM);
                    }
                }
                if uid != u32::MAX {
                    attrs.uid = uid;
                }
                if gid != u32::MAX {
                    attrs.gid = gid;
                }
            }
            _ => return err(libc::EINVAL),
        }
        call.reply_args([attrs.mode as i64, attrs.uid as i64, attrs.gid as i64]);
        if op != 0 {
            inner.metadata.insert(node as u32, attrs);
        }
        0
    }

    /// A node's `security.selinux`, as an inode of the filesystem it stands in has one:
    /// what was set, else genfscon's for sysfs and proc and restorecon's for /dev.
    /// Get: (addr, size), the length, ERANGE if it does not fit, the length alone for
    /// size 0. Set: (addr, len), as a guest's lsetfilecon passes it.
    fn label(&self, call: &Call, node: u32, set: bool, addr: u64, size: u64) -> i64 {
        const MAX: u64 = 4096;
        let Some(attrs) = self.attrs(node) else { return err(libc::ENOENT) };
        if set {
            if size == 0 || size > MAX {
                return err(libc::EINVAL);
            }
            let mut value = vec![0u8; size as usize];
            if let Err(e) = call.read_mem(addr, &mut value) {
                return e;
            }
            self.inner.lock().expect("vfs").labels.insert(node, value);
            return 0;
        }
        let set_label = self.inner.lock().expect("vfs").labels.get(&node).cloned();
        let value = set_label.unwrap_or_else(|| {
            let label: &str = if attrs.path.starts_with("/sys/") {
                "u:object_r:sysfs:s0"
            } else if attrs.path.starts_with("/proc/") {
                "u:object_r:proc:s0"
            } else {
                "u:object_r:device:s0"
            };
            let mut v = label.as_bytes().to_vec();
            v.push(0);
            v
        });
        if size == 0 {
            return value.len() as i64;
        }
        if (value.len() as u64) > size {
            return err(libc::ERANGE);
        }
        match call.write_mem(addr, &value) {
            Ok(()) => value.len() as i64,
            Err(e) => e,
        }
    }

    fn open(&self, call: &Call) -> i64 {
        let Some(peer) = call.take_fd() else {
            return err(libc::EBADF);
        };
        let [node, flags, dev, ino, ..] = call.args;
        let node = node as u32;
        let opener = self.inner.lock().expect("vfs").nodes.get(&node).cloned();
        let (Some(opener), Some(attrs)) = (opener, self.attrs(node)) else {
            return err(libc::ENOENT);
        };
        // The kernel checks the mode before a device's open runs, unless the node is only
        // ever handed out by a call that made its own checks (`Node::mode_checked`).
        let want = match flags as i32 & libc::O_ACCMODE {
            libc::O_RDONLY => 4,
            libc::O_WRONLY => 2,
            _ => 6,
        };
        if opener.mode_checked() && !self.node_allows(call, &attrs, want, true) {
            return err(libc::EACCES);
        }
        let file = match opener.open_by(call, flags as u32) {
            Ok(file) => file,
            Err(errno) => return errno,
        };
        let peer = Sock::from(peer);
        // Nothing to read through the socket of a file whose reads are forwarded, and
        // this is also the POLLIN of a regular file: always ready.
        if attrs.flags & NODE_F_SYNC != 0 && attrs.flags & NODE_F_POLL_IDLE == 0 {
            let _ = peer.shutdown_write();
        }
        let of = self.make((dev as u64, ino as u64), flags as u32, file, Some(peer));
        of.file.attached(Arc::downgrade(&of));
        let r = self.insert(of, node);
        if r < 0 {
            r
        } else {
            0
        }
    }

    /// faccessat of a node, which has no inode the kernel could check.
    fn access(&self, call: &Call) -> i64 {
        let [node, mode, flags, ..] = call.args;
        const AT_EACCESS: i64 = 0x200;
        let Some(attrs) = self.attrs(node as u32) else {
            return err(libc::ENOENT);
        };
        if mode & !7 != 0 {
            return err(libc::EINVAL);
        }
        let effective = flags & AT_EACCESS != 0;
        if self.node_allows(call, &attrs, mode as u32, effective) {
            0
        } else {
            err(libc::EACCES)
        }
    }

    /// An object keyed by an existing inode, with no placeholder behind it.
    #[cfg(feature = "debug-switches")]
    pub fn adopt(&self, key: (u64, u64), node: u32, file: Arc<dyn File>) -> i64 {
        self.insert(self.make(key, libc::O_RDWR as u32, file, None), node)
    }

    /// A new open file of `node` that a call hands the guest, as a driver's ioctl that
    /// makes an fd does (sync_file, M3-05). The placeholder is made here and the guest's
    /// end goes to the guest as its next free fd, close-on-exec: the guest fd, and the
    /// open file. Its last close is the guest's, as for any other.
    pub fn install(
        &self,
        call: &Call,
        node: u32,
        flags: u32,
        file: Arc<dyn File>,
    ) -> Result<(i32, Arc<OpenFile>), i64> {
        let mut fds = [0; 2];
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        if unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) } != 0 {
            return Err(err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENFILE)));
        }
        let (guest, ours) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let key = fstat_key(guest.as_raw_fd()).map_err(|e| err(e.raw_os_error().unwrap_or(libc::EIO)))?;
        let of = self.make(key, flags, file, Some(Sock::from(ours)));
        of.file.attached(Arc::downgrade(&of));
        let r = self.insert(of.clone(), node);
        if r < 0 {
            return Err(r);
        }
        match call.install_file(guest.as_raw_fd()) {
            Ok(fd) => Ok((fd, of)),
            Err(errno) => {
                self.finish(&of);
                Err(errno)
            }
        }
    }

    /// The open file behind a ref, for `--test-ops`.
    #[cfg(feature = "debug-switches")]
    pub fn file_of(&self, reference: i64) -> Option<Arc<OpenFile>> {
        self.get(reference)
    }

    /// The open file a guest fd is a placeholder of, by that socket's (st_dev, st_ino).
    pub fn file_by_key(&self, dev: u64, ino: u64) -> Option<Arc<OpenFile>> {
        let inner = self.inner.lock().expect("vfs");
        let id = inner.objects.lookup(dev, ino)?;
        inner.objects.get(id).cloned()
    }

    fn get(&self, reference: i64) -> Option<Arc<OpenFile>> {
        self.inner.lock().expect("vfs").objects.get(ObjId::from_ref(reference)).cloned()
    }

    #[cfg(feature = "debug-switches")]
    pub fn alive(&self, reference: i64) -> bool {
        self.get(reference).is_some()
    }

    #[cfg(feature = "debug-switches")]
    pub fn drop_object(&self, reference: i64) -> bool {
        match self.get(reference) {
            Some(of) => {
                self.finish(&of);
                true
            }
            None => false,
        }
    }

    /// `n` bytes of data, or with `n` 0 the level.
    #[cfg(feature = "debug-switches")]
    pub fn wake(&self, reference: i64, n: usize) -> i64 {
        match self.get(reference) {
            Some(of) if n == 0 => {
                of.raise();
                0
            }
            Some(of) => of.send(&vec![b'w'; n]) as i64,
            None => err(libc::ESTALE),
        }
    }

    #[cfg(feature = "debug-switches")]
    pub fn objects(&self) -> usize {
        self.inner.lock().expect("vfs").objects.len()
    }

    #[cfg(feature = "debug-switches")]
    pub fn closes_of(&self, reference: i64) -> u64 {
        let inner = self.inner.lock().expect("vfs");
        inner.closes.as_ref().and_then(|c| c.get(&reference).copied()).unwrap_or(0)
    }

    #[cfg(feature = "debug-switches")]
    pub fn closes_all(&self) -> u64 {
        self.closes_all.load(Ordering::Relaxed)
    }
}

fn read_chunk(of: &OpenFile, call: &Call, addr: u64, len: u64, pos: &mut u64) -> Result<u64, i64> {
    let mut buf = vec![0u8; (len as usize).min(RW_CHUNK)];
    let mut done = 0u64;
    while done < len {
        let want = ((len - done) as usize).min(buf.len());
        let n = match of.file.read(of, call, *pos, &mut buf[..want]) {
            Ok(n) => n,
            Err(errno) if done == 0 => return Err(errno),
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        if let Err(errno) = call.write_mem(addr + done, &buf[..n]) {
            if done == 0 {
                return Err(errno);
            }
            break;
        }
        done += n as u64;
        *pos += n as u64;
        if n < want {
            break;
        }
    }
    Ok(done)
}

fn write_chunk(of: &OpenFile, call: &Call, addr: u64, len: u64, pos: &mut u64) -> Result<u64, i64> {
    let mut buf = vec![0u8; (len as usize).min(RW_CHUNK)];
    let mut done = 0u64;
    while done < len {
        let want = ((len - done) as usize).min(buf.len());
        let got = call.read_mem_short(addr + done, &mut buf[..want]);
        if got == 0 {
            if done == 0 {
                return Err(err(libc::EFAULT));
            }
            break;
        }
        let n = match of.file.write(of, call, *pos, &buf[..got]) {
            Ok(n) => n,
            Err(errno) if done == 0 => return Err(errno),
            Err(_) => break,
        };
        done += n as u64;
        *pos += n as u64;
        if n < got || got < want {
            break;
        }
    }
    Ok(done)
}

/// One read or write over `segs`. A negative `pos` is the file offset, held for the
/// whole call as the kernel holds f_pos_lock.
fn transfer(of: &OpenFile, call: &Call, segs: &[(u64, u64)], pos: i64, write: bool) -> i64 {
    let denied = if write { libc::O_RDONLY } else { libc::O_WRONLY };
    if of.access() == denied {
        return err(libc::EBADF);
    }
    let run = |at: &mut u64| {
        let mut total = 0u64;
        for &(addr, len) in segs {
            let len = len.min(MAX_RW - total);
            let step = if write { write_chunk } else { read_chunk };
            match step(of, call, addr, len, at) {
                Ok(n) => {
                    total += n;
                    if n < len {
                        break;
                    }
                }
                Err(errno) if total == 0 => return errno,
                Err(_) => break,
            }
        }
        total as i64
    };
    if pos < 0 {
        let mut offset = of.pos.lock().expect("file offset");
        if write && of.file.write_keeps_offset() {
            let mut at = *offset;
            run(&mut at)
        } else {
            run(&mut offset)
        }
    } else {
        run(&mut (pos as u64))
    }
}

fn transfer_iov(of: &OpenFile, call: &Call, iov: u64, count: i64, pos: i64, write: bool) -> i64 {
    if count < 0 || count as usize > MAX_IOV {
        return err(libc::EINVAL);
    }
    let mut raw = vec![0u8; count as usize * 16];
    if let Err(errno) = call.read_mem(iov, &mut raw) {
        return errno;
    }
    let mut segs = Vec::with_capacity(count as usize);
    for entry in raw.chunks_exact(16) {
        let word = |at: usize| u64::from_le_bytes(entry[at..at + 8].try_into().expect("8 bytes"));
        if word(8) as i64 >= 0 {
            segs.push((word(0), word(8)));
        } else {
            return err(libc::EINVAL);
        }
    }
    transfer(of, call, &segs, pos, write)
}

fn lseek(of: &OpenFile, offset: i64, whence: i32) -> i64 {
    let mut pos = of.pos.lock().expect("file offset");
    let base = match whence {
        libc::SEEK_SET => 0,
        libc::SEEK_CUR => *pos as i64,
        libc::SEEK_END => of.file.size() as i64,
        _ => return err(libc::EINVAL),
    };
    match base.checked_add(offset) {
        Some(next) if next >= 0 => {
            *pos = next as u64;
            next
        }
        _ => err(libc::EINVAL),
    }
}

fn mmap(of: &OpenFile, call: &Call, args: &[i64; 6]) -> i64 {
    let req = MmapReq {
        len: args[1] as u64,
        prot: args[2] as i32,
        flags: args[3] as i32,
        off: args[4] as u64,
    };
    if req.len == 0 || req.off % PAGE != 0 {
        return err(libc::EINVAL);
    }
    let shared_write = req.flags & libc::MAP_SHARED != 0 && req.prot & libc::PROT_WRITE != 0;
    if of.access() == libc::O_WRONLY || (shared_write && of.access() == libc::O_RDONLY) {
        return err(libc::EACCES);
    }
    match of.file.mmap(of, call, &req) {
        Ok(map) => {
            call.reply_fd(map.fd, [map.off as i64, map.prot as i64, map.flags as i64]);
            if map.notify {
                call.reply_notify();
            }
            if map.dontfork {
                call.reply_dontfork();
            }
            0
        }
        Err(errno) => errno,
    }
}

/// Requests from `loader/shim/vfd.c`.
pub fn syscall(call: &Call) -> i64 {
    let vfs = &call.inst().vfs;
    let a = &call.args;
    if call.nr == NR_VFD_META {
        return vfs.metadata(call);
    }
    if call.nr == NR_VFD_OPEN {
        return vfs.open(call);
    }
    if call.nr == NR_VFD_ACCESS {
        return vfs.access(call);
    }
    let Some(of) = vfs.get(a[0]) else {
        return err(libc::ESTALE);
    };
    // Whatever the guest wrote before this call happened before it.
    if !matches!(call.nr, NR_VFD_LSEEK | NR_VFD_MMAP | NR_VFD_MAPPED | NR_VFD_GETDENTS) {
        of.pump();
    }
    match call.nr {
        NR_VFD_IOCTL => of.file.ioctl(&of, call, a[1] as u64, a[2] as u64),
        NR_VFD_READ => transfer(&of, call, &[(a[1] as u64, a[2] as u64)], a[3], false),
        NR_VFD_WRITE => {
            let _write = of.writing.lock().expect("file write");
            let r = transfer(&of, call, &[(a[1] as u64, a[2] as u64)], a[3], true);
            of.file.write_done(&of, call, r)
        }
        NR_VFD_READV => transfer_iov(&of, call, a[1] as u64, a[2], a[3], false),
        NR_VFD_WRITEV => {
            let _write = of.writing.lock().expect("file write");
            let r = transfer_iov(&of, call, a[1] as u64, a[2], a[3], true);
            of.file.write_done(&of, call, r)
        }
        NR_VFD_LSEEK => lseek(&of, a[1], a[2] as i32),
        NR_VFD_MMAP => mmap(&of, call, a),
        NR_VFD_GETDENTS => {
            let mut pos = of.pos.lock().expect("file offset");
            of.file.getdents(&of, call, &mut pos, a[1] as u64, a[2] as u64)
        }
        NR_VFD_MAPPED => {
            of.file.mapped(a[1] as u64);
            0
        }
        _ => err(libc::ENOSYS),
    }
}

/// `new_encode_dev`, as the kernel fills `st_rdev`.
pub const fn mkdev(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

pub fn fstat_key(fd: RawFd) -> io::Result<(u64, u64)> {
    let mut st: libc::stat = unsafe { mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((st.st_dev as u64, st.st_ino as u64))
}
