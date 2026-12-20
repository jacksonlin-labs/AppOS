//! Nodes behind `--test-ops`, one per way a real device can use `crate::vfs`, so
//! `loader/tests/cases/m2_15_*` can reach every path from a guest.

use crate::channel::{Call, Wait};
use crate::shm::NodeAttrs;
use crate::vfs::{mkdev, File, Mapping, MmapReq, Node, OpenFile, Vfs};
use appos_proto::*;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

pub const STREAM_PATH: &str = "/dev/appos_stream";
const MEM_SIZE: u64 = 2 * 4096;
/// `fstat` of a real eventfd on the test devices (M0-09). Only the shape matters.
const ANON_DEV: u64 = 0xd;
const ANON_INO: u64 = 2081;

fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// Bytes go through the placeholder; the object answers each write in upper case.
struct Stream;

impl File for Stream {
    fn ioctl(&self, of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        match cmd as i64 {
            TDEV_ECHO => {
                let mut value = [0u8; 8];
                if let Err(errno) = call.read_mem(arg, &mut value) {
                    return errno;
                }
                let next = u64::from_le_bytes(value).wrapping_add(1);
                match call.write_mem(arg, &next.to_le_bytes()) {
                    Ok(()) => 0,
                    Err(errno) => errno,
                }
            }
            TDEV_SEEN => of.seen() as i64,
            TDEV_LOWER => {
                of.lower(call);
                0
            }
            TDEV_BLOCK => match call.wait(Some(Duration::from_millis(arg)), None) {
                Wait::Cancelled => -ERESTARTSYS,
                Wait::Timeout | Wait::Woken => 0,
            },
            _ => err(libc::ENOTTY),
        }
    }

    fn on_stream(&self, of: &OpenFile, data: &[u8]) {
        of.send(&data.to_ascii_uppercase());
    }
}

/// A pseudo-file shared by every open, with answers: `bad...` is refused.
struct Value {
    data: Arc<Mutex<Vec<u8>>>,
    node: Arc<OnceLock<u32>>,
    vfs: Weak<Vfs>,
}

impl File for Value {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let data = self.data.lock().expect("value");
        let from = (pos as usize).min(data.len());
        let n = (data.len() - from).min(out.len());
        out[..n].copy_from_slice(&data[from..from + n]);
        Ok(n)
    }

    fn write(&self, _of: &OpenFile, _call: &Call, pos: u64, input: &[u8]) -> Result<usize, i64> {
        if input.starts_with(b"bad") {
            return Err(err(libc::EINVAL));
        }
        let mut data = self.data.lock().expect("value");
        let end = pos as usize + input.len();
        if data.len() < end {
            data.resize(end, 0);
        }
        data[pos as usize..end].copy_from_slice(input);
        if let (Some(vfs), Some(&node)) = (self.vfs.upgrade(), self.node.get()) {
            vfs.set_size(node, data.len() as u64);
        }
        Ok(input.len())
    }

    fn size(&self) -> u64 {
        self.data.lock().expect("value").len() as u64
    }
}

/// Memory per open file. Offset 0 holds a marker from the object's side, and
/// `TDEV_SEEN` reads the word at offset 8, so a guest store can be seen here.
struct Memory {
    fd: OwnedFd,
}

fn memfd() -> io::Result<OwnedFd> {
    let name = c"appos-test-mem";
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 1 as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    if unsafe { libc::ftruncate(fd.as_raw_fd(), MEM_SIZE as libc::off_t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn pio(fd: RawFd, bytes: *mut u8, write: bool) -> bool {
    let r = unsafe {
        if write {
            libc::pwrite(fd, bytes.cast(), 8, 0)
        } else {
            libc::pread(fd, bytes.cast(), 8, 8)
        }
    };
    r == 8
}

impl File for Memory {
    fn ioctl(&self, _of: &OpenFile, _call: &Call, cmd: u64, _arg: u64) -> i64 {
        if cmd as i64 != TDEV_SEEN {
            return err(libc::ENOTTY);
        }
        let mut word = [0u8; 8];
        if pio(self.fd.as_raw_fd(), word.as_mut_ptr(), false) {
            i64::from_le_bytes(word)
        } else {
            err(libc::EIO)
        }
    }

    fn size(&self) -> u64 {
        MEM_SIZE
    }

    /// Like binder, this device says what a mapping may be.
    fn mmap(&self, _of: &OpenFile, _call: &Call, req: &MmapReq) -> Result<Mapping, i64> {
        if req.prot & libc::PROT_EXEC != 0 {
            return Err(err(libc::EPERM));
        }
        if req.off.checked_add(req.len).is_none_or(|end| end > MEM_SIZE) {
            return Err(err(libc::EINVAL));
        }
        let fd = self.fd.try_clone().map_err(|_| err(libc::EMFILE))?;
        Ok(Mapping { fd, off: req.off, prot: req.prot, flags: req.flags, notify: false, dontfork: false })
    }
}

fn attrs(path: &str, link: Option<&str>, mode: u32, rdev: u32, flags: u32) -> NodeAttrs {
    NodeAttrs {
        path: path.into(),
        link: link.map(Into::into),
        mode,
        rdev,
        uid: 0,
        gid: 0,
        flags,
        dev: 5,
        ino: rdev as u64 + 1000,
        size: 0,
    }
}

fn stream_node() -> Arc<dyn Node> {
    Arc::new(|_flags: u32| -> Result<Arc<dyn File>, i64> { Ok(Arc::new(Stream)) })
}

pub fn stream_file() -> Arc<dyn File> {
    Arc::new(Stream)
}

pub fn register(vfs: &Arc<Vfs>) {
    const CHR: u32 = libc::S_IFCHR | 0o666;
    let stream = attrs(STREAM_PATH, None, CHR, mkdev(10, 201), 0);
    vfs.register(&stream, stream_node()).expect("stream node");

    let mut anon = attrs("/dev/appos_event", Some("anon_inode:[eventfd]"), 0o600, 0, 0);
    anon.dev = ANON_DEV;
    anon.ino = ANON_INO;
    vfs.register(&anon, stream_node()).expect("anon node");

    let data = Arc::new(Mutex::new(b"initial".to_vec()));
    let node = Arc::new(OnceLock::new());
    let opener = {
        let (data, node, weak) = (data.clone(), node.clone(), Arc::downgrade(vfs));
        move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(Value { data: data.clone(), node: node.clone(), vfs: weak.clone() }))
        }
    };
    let mut value = attrs("/sys/appos/value", None, libc::S_IFREG | 0o644, 0, NODE_F_SYNC);
    value.size = data.lock().expect("value").len() as u64;
    let id = vfs.register(&value, Arc::new(opener)).expect("value node");
    let _ = node.set(id);

    let mem = |_flags: u32| -> Result<Arc<dyn File>, i64> {
        let fd = memfd().map_err(|_| err(libc::ENOMEM))?;
        let mut marker = *b"apposmem";
        if !pio(fd.as_raw_fd(), marker.as_mut_ptr(), true) {
            return Err(err(libc::EIO));
        }
        Ok(Arc::new(Memory { fd }))
    };
    let attrs_mem = attrs("/dev/appos_mem", None, CHR, mkdev(10, 203), 0);
    vfs.register(&attrs_mem, Arc::new(mem)).expect("mem node");
}
