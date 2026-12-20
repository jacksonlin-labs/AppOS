//! The instance's uevents (M3-14): `crate::uevent` given its sockets and its sysfs.
//! `loader/shim/proto.h`, Uevents, has the guest side.
//!
//! Every device here is a kernel `struct device` under `/sys/devices/virtual`: a
//! directory with `uevent` and `dev` in it. ueventd's cold boot walks `/sys/devices`
//! and writes `add` into every `uevent` it finds; the write sends that device's event to
//! every socket, before it returns, which is when ueventd reads its socket. So the walk
//! has to find these devices: `/sys/devices/virtual` and each subsystem directory are
//! nodes listing only what is registered here, while deeper host paths
//! (`/sys/devices/virtual/net/lo/...`) are still the host's.
use crate::bootconfig::copy_text;
use crate::channel::Call;
use crate::shm::NodeAttrs;
use crate::storage::{dents, DirEnt};
use crate::uevent::{Device, Hub};
use crate::vfs::{File, OpenFile, Vfs};
use appos_proto::NODE_F_SYNC;
use std::collections::HashMap;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex, Weak};

const SYSFS_DEV: u64 = 20;
const INO_BASE: u64 = 0x30000;
/// Where the kernel's virtual devices are, as a devpath.
pub const VIRTUAL: &str = "/devices/virtual";
/// Room for a burst: a connected pair's datagrams count against the sender's buffer.
const SNDBUF: libc::c_int = 4 << 20;

const fn err(e: i32) -> i64 {
    -(e as i64)
}

pub struct Uevents {
    vfs: Arc<Vfs>,
    me: Weak<Uevents>,
    inner: Mutex<Inner>,
}

struct Inner {
    hub: Hub<OwnedFd>,
    /// A device's nodes, by devpath.
    nodes: HashMap<String, Vec<u32>>,
    /// Directories that stay once made: `/sys/devices/virtual` and each subsystem's.
    dirs: HashMap<String, u32>,
    next_ino: u64,
}

impl Uevents {
    pub fn new(vfs: Arc<Vfs>) -> Arc<Uevents> {
        let this = Arc::new_cyclic(|me| Uevents {
            vfs,
            me: me.clone(),
            inner: Mutex::new(Inner {
                hub: Hub::new(),
                nodes: HashMap::new(),
                dirs: HashMap::new(),
                next_ino: INO_BASE,
            }),
        });
        let mut inner = this.inner.lock().expect("uevents");
        this.devices_node(&mut inner);
        this.dir_node(&mut inner, VIRTUAL);
        drop(inner);
        this
    }

    /// `/sys/devices`, where the walk starts. An App may not list the host's on either
    /// device, so without this ueventd's cold boot found nothing at all: `virtual`, and
    /// whatever of the host's the service may see (none on the devices; paths below
    /// them are still the host's).
    fn devices_node(&self, inner: &mut Inner) {
        let ino = Self::ino(inner);
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            let mut names: Vec<String> = std::fs::read_dir("/sys/devices")
                .map(|dir| dir.flatten().filter_map(|e| e.file_name().into_string().ok()).collect())
                .unwrap_or_default();
            names.retain(|n| n != "virtual");
            names.sort();
            names.insert(0, "virtual".into());
            let mut entries = vec![DirEnt::new(".", ino, libc::DT_DIR), DirEnt::new("..", ino, libc::DT_DIR)];
            entries.extend(names.iter().map(|n| DirEnt::new(n, ino + 1, libc::DT_DIR)));
            Ok(Arc::new(Dir(entries)))
        };
        if let Err(e) = self.vfs.register(&Self::attrs("/sys/devices".into(), libc::S_IFDIR | 0o755, ino), Arc::new(open)) {
            eprintln!("appos-kernel: sysfs /sys/devices: {e:?}");
        }
    }

    fn ino(inner: &mut Inner) -> u64 {
        inner.next_ino += 1;
        inner.next_ino
    }

    fn attrs(path: String, mode: u32, ino: u64) -> NodeAttrs {
        NodeAttrs { path, link: None, mode, rdev: 0, uid: 0, gid: 0, flags: NODE_F_SYNC, dev: SYSFS_DEV, ino, size: 4096 }
    }

    /// A directory listing the next level of devpaths below `devpath`.
    fn dir_node(&self, inner: &mut Inner, devpath: &str) {
        if inner.dirs.contains_key(devpath) {
            return;
        }
        let ino = Self::ino(inner);
        let me = self.me.clone();
        let at = devpath.to_owned();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            let this = me.upgrade().ok_or(err(libc::ENOENT))?;
            let names = this.inner.lock().expect("uevents").hub.children(&at);
            let mut entries = vec![DirEnt::new(".", ino, libc::DT_DIR), DirEnt::new("..", ino, libc::DT_DIR)];
            entries.extend(names.iter().map(|n| DirEnt::new(n, ino + 1, libc::DT_DIR)));
            Ok(Arc::new(Dir(entries)))
        };
        match self.vfs.register(&Self::attrs(format!("/sys{devpath}"), libc::S_IFDIR | 0o755, ino), Arc::new(open)) {
            Ok(node) => {
                inner.dirs.insert(devpath.to_owned(), node);
            }
            Err(e) => eprintln!("appos-kernel: sysfs {devpath}: {e:?}"),
        }
    }

    fn device_nodes(&self, inner: &mut Inner, dev: &Device) -> Vec<u32> {
        let base = format!("/sys{}", dev.devpath);
        let mut nodes = Vec::new();
        let dir = Self::ino(inner);
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(Dir(vec![
                DirEnt::new(".", dir, libc::DT_DIR),
                DirEnt::new("..", dir, libc::DT_DIR),
                DirEnt::new("dev", dir + 1, libc::DT_REG),
                DirEnt::new("uevent", dir + 2, libc::DT_REG),
            ])))
        };
        nodes.extend(self.vfs.register(&Self::attrs(base.clone(), libc::S_IFDIR | 0o755, dir), Arc::new(open)).ok());
        let text = dev.dev_file();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> { Ok(Arc::new(DevFile(text.clone()))) };
        let ino = Self::ino(inner);
        nodes.extend(self.vfs.register(&Self::attrs(format!("{base}/dev"), libc::S_IFREG | 0o444, ino), Arc::new(open)).ok());
        let me = self.me.clone();
        let devpath = dev.devpath.clone();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(UeventFile { owner: me.clone(), devpath: devpath.clone(), pending: Mutex::new(Vec::new()) }))
        };
        let ino = Self::ino(inner);
        nodes.extend(self.vfs.register(&Self::attrs(format!("{base}/uevent"), libc::S_IFREG | 0o644, ino), Arc::new(open)).ok());
        nodes
    }

    /// device_add: the sysfs side first, then `add` to every socket.
    pub fn add(&self, dev: Device) {
        let mut inner = self.inner.lock().expect("uevents");
        if let Some(old) = inner.nodes.remove(&dev.devpath) {
            for node in old {
                self.vfs.unregister(node);
            }
        }
        // Every directory between /devices/virtual and the device.
        if let Some(rest) = dev.devpath.strip_prefix(VIRTUAL) {
            let mut at = VIRTUAL.to_owned();
            let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
            for part in parts.iter().take(parts.len().saturating_sub(1)) {
                at.push('/');
                at.push_str(part);
                self.dir_node(&mut inner, &at);
            }
        }
        let nodes = self.device_nodes(&mut inner, &dev);
        inner.nodes.insert(dev.devpath.clone(), nodes);
        inner.hub.add(dev);
    }

    /// device_del: `remove`, then the sysfs side goes.
    pub fn remove(&self, devpath: &str) {
        let mut inner = self.inner.lock().expect("uevents");
        inner.hub.remove(devpath);
        for node in inner.nodes.remove(devpath).unwrap_or_default() {
            self.vfs.unregister(node);
        }
    }

    pub fn change(&self, devpath: &str) {
        self.inner.lock().expect("uevents").hub.emit(devpath, crate::uevent::Action::Change, &[]);
    }

    /// `UEVENT_OPEN`: the service's end of a guest's uevent socket.
    pub fn open(&self, call: &Call) -> i64 {
        let Some(fd) = call.take_fd() else { return err(libc::EBADF) };
        // The host's wmem_max caps it; failing leaves the default, which still holds dozens.
        // SAFETY: a valid fd and a c_int option value.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&SNDBUF as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        match self.inner.lock().expect("uevents").hub.subscribe(fd) {
            Ok(()) => 0,
            Err(e) => err(e),
        }
    }

    #[cfg(test)]
    pub fn seqnum(&self) -> u64 {
        self.inner.lock().expect("uevents").hub.seqnum()
    }
}

/// The devices of the kernel the guest has before any driver it loads: mem's and tty's
/// (drivers/char/mem.c, drivers/tty/tty_io.c, DEVMODE from their devnode) and the two
/// misc controls the service serves. ueventd makes their `/dev` nodes from these, as
/// on the reference AVD.
pub fn standard(dm_minor: u32, loop_minor: u32) -> Vec<Device> {
    let dev = |subsystem: &str, name: &str, major: u32, minor: u32, devname: &str, devmode: Option<u32>| Device {
        devpath: format!("{VIRTUAL}/{subsystem}/{name}"),
        subsystem: subsystem.into(),
        major,
        minor,
        devname: devname.into(),
        devmode,
        devtype: None,
    };
    vec![
        dev("mem", "null", 1, 3, "null", Some(0o666)),
        dev("mem", "zero", 1, 5, "zero", Some(0o666)),
        dev("mem", "full", 1, 7, "full", Some(0o666)),
        dev("mem", "random", 1, 8, "random", Some(0o666)),
        dev("mem", "urandom", 1, 9, "urandom", Some(0o666)),
        dev("mem", "kmsg", 1, 11, "kmsg", Some(0o644)),
        dev("tty", "tty", 5, 0, "tty", Some(0o666)),
        dev("tty", "ptmx", 5, 2, "ptmx", Some(0o666)),
        dev("misc", "device-mapper", 10, dm_minor, "mapper/control", None),
        dev("misc", "loop-control", 10, loop_minor, "loop-control", None),
        dev("misc", "ashmem", 10, 125, "ashmem", None),
        dev("misc", "goldfish_sync", 10, 120, "goldfish_sync", None),
        dev("misc", "goldfish_pipe_dprctd", 10, 121, "goldfish_pipe_dprctd", None),
        dev("misc", "goldfish_address_space", 10, 122, "goldfish_address_space", None),
    ]
}

/// A whole disk of the block layer under `/devices/virtual/block`: loop and dm.
pub fn disk(name: &str, major: u32, minor: u32) -> Device {
    Device {
        devpath: format!("{VIRTUAL}/block/{name}"),
        subsystem: "block".into(),
        major,
        minor,
        devname: name.into(),
        devmode: None,
        devtype: Some("disk".into()),
    }
}

struct Dir(Vec<DirEnt>);

impl File for Dir {
    fn read(&self, _of: &OpenFile, _call: &Call, _pos: u64, _out: &mut [u8]) -> Result<usize, i64> {
        Err(err(libc::EISDIR))
    }
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, _data: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EBADF))
    }
    fn getdents(&self, _of: &OpenFile, call: &Call, pos: &mut u64, addr: u64, size: u64) -> i64 {
        let was = *pos;
        let bytes = match dents(&self.0, pos, size as usize) {
            Ok(bytes) => bytes,
            Err(errno) => return err(errno),
        };
        match call.write_mem(addr, &bytes) {
            Ok(()) => bytes.len() as i64,
            Err(errno) => {
                *pos = was;
                errno
            }
        }
    }
    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

struct DevFile(String);

impl File for DevFile {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        Ok(copy_text(self.0.as_bytes(), pos, out))
    }
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, _data: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EACCES))
    }
}

/// `uevent`: dev_uevent's keys to read; one write is one uevent_store.
struct UeventFile {
    owner: Weak<Uevents>,
    devpath: String,
    pending: Mutex<Vec<u8>>,
}

impl File for UeventFile {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let owner = self.owner.upgrade().ok_or(err(libc::ENODEV))?;
        let text = owner.inner.lock().expect("uevents").hub.device(&self.devpath).map(|d| d.uevent_file());
        Ok(copy_text(text.unwrap_or_default().as_bytes(), pos, out))
    }
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        // sysfs takes at most a page of one write.
        let mut pending = self.pending.lock().expect("uevent write");
        let room = 4095usize.saturating_sub(pending.len());
        pending.extend_from_slice(&data[..data.len().min(room)]);
        Ok(data.len())
    }
    fn write_done(&self, _of: &OpenFile, _call: &Call, result: i64) -> i64 {
        let data = std::mem::take(&mut *self.pending.lock().expect("uevent write"));
        if result < 0 {
            return result;
        }
        let Some(owner) = self.owner.upgrade() else { return err(libc::ENODEV) };
        let sent = owner.inner.lock().expect("uevents").hub.synth(&self.devpath, &data);
        match sent {
            Ok(_) => result,
            Err(e) => err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_devices_are_the_kernels() {
        let devs = standard(236, 237);
        let zero = devs.iter().find(|d| d.devpath == "/devices/virtual/mem/zero").unwrap();
        assert_eq!(zero.uevent_file(), "MAJOR=1\nMINOR=5\nDEVNAME=zero\nDEVMODE=0666\n");
        let dm = devs.iter().find(|d| d.subsystem == "misc" && d.minor == 236).unwrap();
        assert_eq!(dm.name(), "device-mapper");
        assert_eq!(dm.uevent_file(), "MAJOR=10\nMINOR=236\nDEVNAME=mapper/control\n");
        let ashmem = devs.iter().find(|d| d.devpath == "/devices/virtual/misc/ashmem").unwrap();
        assert_eq!(ashmem.uevent_file(), "MAJOR=10\nMINOR=125\nDEVNAME=ashmem\n");
        assert_eq!(disk("loop3", 7, 3).uevent_file(), "MAJOR=7\nMINOR=3\nDEVNAME=loop3\nDEVTYPE=disk\n");
    }
}
