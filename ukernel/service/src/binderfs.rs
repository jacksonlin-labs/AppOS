//! What a guest sees of Binder: the device nodes of binderfs, backed by the state
//! machine in `appos_binder`. The nodes copy the guest kernel's (`docs/01` §5.2):
//! `/dev/{binder,hwbinder,vndbinder}` are links into `/dev/binderfs`, and `features/`
//! has exactly the two files of 6.1.23-android14-4, so libbinder probes what that
//! kernel offers and nothing newer. Only nodes exist under `/dev/binderfs`
//! (`crate::storage`), so nothing the kernel lacks can turn up from the host.

use crate::channel::{Call, Wait};
use crate::identity;
use crate::instance::{Instance, Proc};
use crate::shm::NodeAttrs;
use crate::vfs::{mkdev, File, Mapping, MmapReq, Node, OpenFile, Vfs};
use appos_binder::uapi::{BINDER_CTL_ADD, SIZE_BINDERFS_DEVICE};
use appos_binder::{BufferSpace, Caller, Driver, GuestFile, Opener, PollLevel, ProcId, Sleep, Waker};
use appos_proto::NODE_F_SYNC;
use std::cell::RefCell;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock, Weak};

const MAJOR: u32 = 507;
const MINOR_CONTROL: u32 = 0;
const FIRST_DEVICES: [(&str, u32); 3] = [("binder", 1), ("hwbinder", 2), ("vndbinder", 3)];
/// `st_dev` of the guest's binderfs, which only has to differ from the host's files.
const BINDERFS_DEV: u64 = 0x2e;
const FEATURES: [&str; 2] = ["extended_error", "oneway_spam_detection"];
const NAME_MAX: usize = 255;
const MAP_TYPE: i32 = 0xf;

fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// One per channel thread, which is one guest thread: a wake must reach this
/// thread's `Call::wait` and no other.
struct EventWaker(OwnedFd);

impl Waker for EventWaker {
    fn wake(&self) {
        let one = 1u64.to_ne_bytes();
        // A full counter still reads as a wake, so a failed write loses nothing.
        let _ = unsafe { libc::write(self.0.as_raw_fd(), one.as_ptr().cast(), one.len()) };
    }
}

thread_local! {
    static WAKER: RefCell<Option<Arc<EventWaker>>> = const { RefCell::new(None) };
}

fn thread_waker() -> Arc<EventWaker> {
    WAKER.with(|slot| {
        slot.borrow_mut()
            .get_or_insert_with(|| {
                let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
                assert!(fd >= 0, "binder waker: {}", std::io::Error::last_os_error());
                Arc::new(EventWaker(unsafe { OwnedFd::from_raw_fd(fd) }))
            })
            .clone()
    })
}

struct GuestOpener {
    inst: Weak<Instance>,
    proc: Arc<Proc>,
}

impl Opener for GuestOpener {
    fn euid(&self) -> u32 {
        self.inst.upgrade().map_or(0, |inst| identity::main_euid(&inst, &self.proc))
    }
}

struct GuestCaller<'a> {
    call: &'a Call<'a>,
}

impl Caller for GuestCaller<'_> {
    fn pid(&self) -> i32 {
        self.call.inst().identity.h2g(i64::from(self.call.proc().host_pid)) as i32
    }

    fn tid(&self) -> i32 {
        self.call.tid() as i32
    }

    fn euid(&self) -> u32 {
        identity::euid_of(self.call)
    }

    fn read_mem(&self, addr: u64, out: &mut [u8]) -> Result<(), i64> {
        self.call.read_mem(addr, out)
    }

    fn read_mem_short(&self, addr: u64, out: &mut [u8]) -> usize {
        self.call.read_mem_short(addr, out)
    }

    fn write_mem(&self, addr: u64, data: &[u8]) -> Result<(), i64> {
        self.call.write_mem(addr, data)
    }

    fn read_mems(&self, ranges: &mut [(u64, &mut [u8])]) -> Result<(), i64> {
        self.call.read_mems(ranges)
    }

    fn write_mems(&self, ranges: &[(u64, &[u8])]) -> Result<(), (usize, i64)> {
        self.call.write_mems(ranges)
    }

    fn waker(&self) -> Arc<dyn Waker> {
        thread_waker()
    }

    fn sleep(&self) -> Sleep {
        let waker = thread_waker();
        let fd = waker.0.as_raw_fd();
        match self.call.wait(None, Some(fd)) {
            Wait::Woken => {
                let mut count = [0u8; 8];
                let _ = unsafe { libc::read(fd, count.as_mut_ptr().cast(), count.len()) };
                Sleep::Woken
            }
            Wait::Cancelled | Wait::Timeout => Sleep::Interrupted,
        }
    }

    fn take_fd(&self, fd: i32) -> Result<GuestFile, i64> {
        self.call.guest_file(fd).map(|file| Box::new(file) as GuestFile)
    }

    fn install_fd(&self, file: &GuestFile) -> Result<i32, i64> {
        let file = file.downcast_ref::<OwnedFd>().expect("take_fd made it");
        self.call.install_file(file.as_raw_fd())
    }

    fn close_fd(&self, fd: i32) {
        // A guest that closed it first is its own affair.
        let _ = self.call.close_guest_fd(fd);
    }
}

/// The receive area: a memfd, mapped here for writing and by the guest for reading.
/// F_SEAL_FUTURE_WRITE is added after this writable mapping exists and before the fd
/// reaches the guest. It keeps new shared mappings read-only while we can still write.
/// See `dev/change-requests/M2-11-1.md` for the target kernels' support.
struct SharedArea {
    base: *mut u8,
    len: usize,
}

// The mapping is ours alone on this side and lives as long as this struct.
unsafe impl Send for SharedArea {}

impl SharedArea {
    fn new(fd: RawFd, len: usize) -> Option<SharedArea> {
        let base = unsafe {
            libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0)
        };
        (base != libc::MAP_FAILED).then_some(SharedArea { base: base.cast(), len })
    }
}

impl Drop for SharedArea {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

impl BufferSpace for SharedArea {
    fn write(&mut self, off: usize, data: &[u8]) {
        assert!(off + data.len() <= self.len);
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.base.add(off), data.len()) };
    }

    fn clear(&mut self, off: usize, len: usize) {
        assert!(off + len <= self.len);
        unsafe { std::ptr::write_bytes(self.base.add(off), 0, len) };
    }
}

fn area_memfd(len: usize) -> Option<OwnedFd> {
    let name = c"binder-area";
    let flags = (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint;
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) };
    if fd < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } != 0 {
        return None;
    }
    let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW;
    (unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } == 0).then_some(fd)
}

struct Level(OnceLock<Weak<OpenFile>>);

impl PollLevel for Level {
    fn raise(&self) {
        if let Some(file) = self.0.get().and_then(Weak::upgrade) {
            file.raise();
        }
    }
}

/// One open of a binder device, which to the state machine is one process.
struct BinderFile {
    driver: Arc<Driver>,
    proc: ProcId,
    level: Arc<Level>,
}

impl File for BinderFile {
    fn attached(&self, of: Weak<OpenFile>) {
        let _ = self.level.0.set(of);
    }

    fn ioctl(&self, of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        #[cfg(feature = "debug-switches")]
        let trace = call.inst().trace.load(Ordering::Relaxed);
        #[cfg(feature = "debug-switches")]
        if trace {
            self.driver.watch_manager(true);
        }
        let nonblock = call.args[3] as i32 & libc::O_NONBLOCK != 0;
        let caller = GuestCaller { call };
        let result = self.driver.ioctl(self.proc, &caller, cmd as u32, arg, nonblock);
        if result.lower {
            of.lower(call);
            // Work may have come between the ioctl's decision and this lower.
            self.driver.relevel(self.proc);
        }
        #[cfg(feature = "debug-switches")]
        if trace {
            for event in self.driver.take_manager_events() {
                eprintln!(
                    "appos-kernel: sm {} '{}' from {} -> status {} object {}",
                    event.op, event.name, event.pid, event.status, u8::from(event.object),
                );
            }
        }
        result.ret
    }

    fn mmap(&self, _of: &OpenFile, call: &Call, req: &MmapReq) -> Result<Mapping, i64> {
        let caller = GuestCaller { call };
        let size = self.driver.check_mmap(self.proc, &caller, req.len, req.prot)?;
        let fd = area_memfd(size).ok_or(err(libc::ENOMEM))?;
        let space = SharedArea::new(fd.as_raw_fd(), size).ok_or(err(libc::ENOMEM))?;
        // Existing writable mappings survive this seal; the guest gets the fd only
        // after it succeeds. Do not fall back to an unsealed receive area.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_FUTURE_WRITE) } != 0 {
            return Err(err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
        }
        self.driver.map_area(self.proc, Box::new(space), size);
        // Where it goes is the guest's business. What it is, is not.
        let flags = (req.flags & !MAP_TYPE) | libc::MAP_SHARED;
        Ok(Mapping { fd, off: 0, prot: req.prot, flags, notify: true, dontfork: true })
    }

    fn mapped(&self, addr: u64) {
        self.driver.area_mapped(self.proc, addr);
    }

    fn on_last_close(&self) {
        self.driver.release(self.proc);
    }
}

struct Device {
    driver: Arc<Driver>,
    index: usize,
}

impl Node for Device {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Err(err(libc::EINVAL))
    }

    fn open_by(&self, call: &Call, _flags: u32) -> Result<Arc<dyn File>, i64> {
        let caller = GuestCaller { call };
        let (inst, opener) = call.owners();
        let opener = Arc::new(GuestOpener { inst: Arc::downgrade(&inst), proc: opener });
        // binder_open keeps the opener's cred; a transaction's secctx is its context.
        let secctx = crate::identity::caller(call).sec.current.clone();
        let proc = self.driver.open(self.index, &caller, opener, secctx.as_bytes());
        let level = Arc::new(Level(OnceLock::new()));
        self.driver.set_level(proc, level.clone());
        Ok(Arc::new(BinderFile { driver: self.driver.clone(), proc, level }))
    }
}

/// `binder-control`: makes new devices.
struct Control {
    driver: Arc<Driver>,
    vfs: Weak<Vfs>,
    next_minor: Arc<AtomicU32>,
}

impl File for Control {
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        if cmd as u32 != BINDER_CTL_ADD {
            return err(libc::EINVAL);
        }
        let mut raw = [0u8; SIZE_BINDERFS_DEVICE];
        if let Err(e) = call.read_mem(arg, &mut raw) {
            return e;
        }
        let name_len = raw[..=NAME_MAX].iter().position(|&b| b == 0).unwrap_or(NAME_MAX + 1);
        if name_len == 0 || name_len > NAME_MAX {
            return err(libc::EINVAL);
        }
        let Ok(name) = std::str::from_utf8(&raw[..name_len]) else { return err(libc::EINVAL) };
        if name.contains('/') {
            return err(libc::EACCES);
        }
        let Some(vfs) = self.vfs.upgrade() else { return err(libc::EIO) };
        let path = format!("/dev/binderfs/{name}");
        if vfs.node_id(&path).is_some() {
            return err(libc::EEXIST);
        }
        let minor = self.next_minor.fetch_add(1, Ordering::Relaxed);
        let device = Device { driver: self.driver.clone(), index: self.driver.add_device() };
        let mut attrs = char_attrs(&path, None, minor);
        // 0666, not the 0600 of real binderfs: no chmod reaches a virtual node, and only
        // the scenarios make devices, the image never does.
        attrs.mode = libc::S_IFCHR | 0o666;
        if vfs.register(&attrs, Arc::new(device)).is_err() {
            return err(libc::ENOSPC);
        }
        raw[256..260].copy_from_slice(&MAJOR.to_le_bytes());
        raw[260..264].copy_from_slice(&minor.to_le_bytes());
        match call.write_mem(arg, &raw) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }
}

struct ControlNode {
    driver: Arc<Driver>,
    vfs: Weak<Vfs>,
    next_minor: Arc<AtomicU32>,
}

impl Node for ControlNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Ok(Arc::new(Control {
            driver: self.driver.clone(),
            vfs: self.vfs.clone(),
            next_minor: self.next_minor.clone(),
        }))
    }
}

/// A file under `features/`: the digit libbinder reads to learn a feature exists.
struct Feature;

const FEATURE_TEXT: &[u8] = b"1\n";

impl File for Feature {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let from = (pos as usize).min(FEATURE_TEXT.len());
        let n = (FEATURE_TEXT.len() - from).min(out.len());
        out[..n].copy_from_slice(&FEATURE_TEXT[from..from + n]);
        Ok(n)
    }
}

fn char_attrs(path: &str, link: Option<&str>, minor: u32) -> NodeAttrs {
    NodeAttrs {
        path: path.into(),
        link: link.map(Into::into),
        mode: libc::S_IFCHR | 0o666,
        rdev: mkdev(MAJOR, minor),
        uid: 0,
        gid: 0,
        flags: 0,
        dev: BINDERFS_DEV,
        ino: u64::from(minor) + 2,
        size: 0,
    }
}

pub fn register(vfs: &Arc<Vfs>) {
    let driver = Driver::new();
    let next_minor = Arc::new(AtomicU32::new(FIRST_DEVICES.len() as u32 + 1));
    let mut control = char_attrs("/dev/binderfs/binder-control", None, MINOR_CONTROL);
    control.mode = libc::S_IFCHR | 0o600;
    let opener = ControlNode { driver: driver.clone(), vfs: Arc::downgrade(vfs), next_minor };
    vfs.register(&control, Arc::new(opener)).expect("binder-control node");

    for (name, minor) in FIRST_DEVICES {
        let index = driver.add_device();
        let path = format!("/dev/binderfs/{name}");
        let device = Arc::new(Device { driver: driver.clone(), index });
        vfs.register(&char_attrs(&path, None, minor), device.clone()).expect("binder node");
        let mut link = char_attrs(&format!("/dev/{name}"), Some(&path), minor);
        link.mode = libc::S_IFLNK | 0o777;
        link.rdev = 0;
        vfs.register(&link, device).expect("binder link");
    }

    let opener = Arc::new(|_flags: u32| -> Result<Arc<dyn File>, i64> { Ok(Arc::new(Feature)) });
    for (i, name) in FEATURES.iter().enumerate() {
        let attrs = NodeAttrs {
            path: format!("/dev/binderfs/features/{name}"),
            link: None,
            mode: libc::S_IFREG | 0o444,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: BINDERFS_DEV,
            ino: 1000 + i as u64,
            size: 0,
        };
        vfs.register(&attrs, opener.clone()).expect("feature node");
    }
}
