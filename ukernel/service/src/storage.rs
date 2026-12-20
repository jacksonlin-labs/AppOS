//! Block devices that are not there. apexd drives `/dev/loop-control`, `/dev/block/loopN`,
//! `/dev/device-mapper` and `mount` as it would on a real kernel, and all of that lands
//! here: `looptable` and `dmtable` keep the state, this file gives it nodes, guest
//! memory and the devices' sysfs, and turns a mount of one of them into a view of the
//! payload `apexstore` knows by identity. Nothing is ever read as a filesystem.
//! `docs/01` §6.2 has the plan, `research/verify/apex-fs-vold.md` the facts.
//!
//! Who holds what, the kernel's `disk_openers`: a guest open, a dm table and a mount each
//! count one on the device below, and AUTOCLEAR and `DM_DEV_REMOVE` go by that count.
//! A guest's close reaches the reactor when it gets there, so every call that can see
//! the count first settles the devices' open files: `Vfs::settle`.
//!
//! Lock order: `State`, then the vfs lock. Nothing here runs under the vfs lock.

use crate::apexstore::{Entry, Store};
use crate::blockabi::*;
use crate::channel::Call;
use crate::dmtable::{DmEvent, DmHost, DmTable, DM_MAJOR};
use crate::identity;
use crate::looptable::{Backing as LoopBacking, LoopTable, LOOP_MAJOR, PART_SHIFT};
use crate::mntns::*;
use crate::shm::{NodeAttrs, NsRow};
use crate::vfs::{mkdev, File, Node, OpenFile, Vfs};
use appos_proto::*;
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

const CAP_SYS_ADMIN: u32 = 21;
/// What the kernel leaves there at boot, `CONFIG_BLK_DEV_LOOP_MIN_COUNT` of GKI. apexd's
/// `LOOP_CTL_ADD` counts on `EEXIST` for id 0.
const PREALLOCATED_LOOPS: u32 = 16;
const MISC_MAJOR: u32 = 10;
const LOOP_CTRL_MINOR: u32 = 237;
const DM_CTRL_MINOR: u32 = 236;
/// `st_dev` of what lives in `/dev` and `/sys`. Only has to differ from the host's.
pub const DEVTMPFS_DEV: u64 = 5;
const SYSFS_DEV: u64 = 20;
/// `st_dev` of tracefs (M3-03), its own superblock as on the emulator (0:11 there).
const TRACEFS_DEV: u64 = 11;
/// AID_READTRACEFS: tracefs is mounted gid=3012.
const AID_READTRACEFS: u32 = 3012;
const SECTOR: u64 = 512;
const PAGE: u32 = 4096;
const MAX_DM_PARAM: usize = 16 << 20;
const MAX_PATH: usize = 4096;
const MNT_FORCE: i64 = 1;
const MNT_DETACH: i64 = 2;
const MNT_EXPIRE: i64 = 4;
const UMOUNT_NOFOLLOW: i64 = 8;
const MS_REC: u64 = 1 << 14;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
/// `MS_LAZYTIME`: kept by the superblock (`SB_LAZYTIME`), shown with its options.
const MS_LAZYTIME_: u64 = 1 << 25;
/// `st_dev` of a namespace file.
const NSFS_DEV: u64 = 4;
/// What a FUSE mount is a view of (docs/12 §8.2): the emulated volume's lower directory.
const FUSE_LOWER: &str = "/data/media";
/// Trees only the service fills. With a host path under them, the host's own would show.
/// M7-09: the guest's power supplies are the App's readings (battery.rs), never the host's.
const OWNED: [&str; 4] = ["/dev/block", "/dev/binderfs", "/sys/block", crate::battery::CLASS];
/// Where first_stage mounts selinuxfs. On the image it is the service's too: until that
/// mount it is an empty directory, not the host's selinuxfs, so libselinux finds none.
const SELINUX_MNT: &str = "/sys/fs/selinux";
/// Image-only empty trees: ProcessKernelDt must never import the host's ro.boot.*.
const IMAGE_OWNED: [&str; 3] = [SELINUX_MNT, "/proc/device-tree", "/sys/firmware/devicetree"];
/// Explicit 6.1 GKI absences: never expose an older host's obsolete sysctl here.
/// M7-07: and fuse-bpf's feature file, whatever the host kernel has (6.1 says `supported`,
/// 4.19 hides it): vold and MediaProvider's FuseDaemon take the plain FUSE path on both,
/// with vold's Android/data and Android/obb binds (research/m7/spike-fuse, observation 2).
const IMAGE_ABSENT: [&str; 7] = [
    "/proc/sys/kernel/sched_latency_ns", "/proc/sys/kernel/sched_wakeup_granularity_ns",
    "/proc/sys/kernel/sched_tunable_scaling", "/proc/sys/vm/min_free_order_shift",
    "/proc/sys/net/ipv4/tcp_default_init_rwnd", "/proc/sys/abi/swp",
    "/sys/fs/fuse/features/fuse_bpf",
];
/// The longest the device stack under a mount can be: a dm device, or two, on a loop.
const MAX_STACK: usize = 8;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Blk {
    Loop(u32),
    Dm(u32),
}

impl Blk {
    fn of(dev: (u32, u32)) -> Option<Blk> {
        match dev.0 {
            LOOP_MAJOR => Some(Blk::Loop(dev.1 >> PART_SHIFT)),
            DM_MAJOR => Some(Blk::Dm(dev.1)),
            _ => None,
        }
    }

    fn dev(self) -> (u32, u32) {
        match self {
            Blk::Loop(id) => (LOOP_MAJOR, id << PART_SHIFT),
            Blk::Dm(minor) => (DM_MAJOR, minor),
        }
    }

    fn name(self) -> String {
        match self {
            Blk::Loop(id) => format!("loop{id}"),
            Blk::Dm(minor) => format!("dm-{minor}"),
        }
    }
}

/// dm slaves also include the image's virtio partitions and vold's userdata disk.
fn blk_name(layout: &crate::firststage::FirstStageLayout, dev: (u32, u32)) -> Option<String> {
    if let Some(blk) = Blk::of(dev) {
        Some(blk.name())
    } else if let Some(disk) = layout.disks.iter().find(|disk| disk.dev == dev) {
        Some(disk.name.clone())
    } else if dev == (8, 48) {
        Some("vdc".into())
    } else {
        None
    }
}

/// MountHandler finds a partition's parent by looking below each whole disk.
fn sys_block_dirs(layout: &crate::firststage::FirstStageLayout) -> Vec<String> {
    let mut dirs = Vec::new();
    for whole in layout.disks.iter().filter(|disk| {
        !disk.name.as_bytes().last().is_some_and(u8::is_ascii_digit)
    }) {
        dirs.push(format!("/sys/block/{}", whole.name));
        for part in &layout.disks {
            if part.name.strip_prefix(whole.name.as_str()).is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
            }) {
                dirs.push(format!("/sys/block/{}/{}", whole.name, part.name));
            }
        }
    }
    // vdc is a whole disk, so there is deliberately no /sys/block/vdc/vdc.
    dirs.push("/sys/block/vdc".into());
    dirs
}

/// The backing file as a file of our own: the guest's fd may be `O_DIRECT`, and a read
/// here is for whatever buffer the guest gave.
struct BackingFile {
    fd: OwnedFd,
    path: String,
}

type Loops = LoopTable<Arc<BackingFile>>;

#[derive(Clone)]
enum Attr {
    Text(&'static str),
    ZramDisksize,
    ZramSize,
    /// Reads back what was written, or this default.
    Tunable(&'static str),
    Size(Blk),
    Ro(Blk),
    BackingFile(u32),
    Offset(u32),
    SizeLimit(u32),
    LoFlag(u32, u32),
    DmName(u32),
    DmUuid(u32),
    DmSuspended(u32),
}

struct DirRef {
    mount: u32,
    opened: bool,
}

/// What a directory node says of itself to stat.
struct DirShape {
    mode: u32,
    uid: u32,
    gid: u32,
    ino: u64,
    size: u64,
}

struct State {
    loops: Loops,
    dm: DmTable,
    /// Opens, tables and mounts on each dm device.
    dm_opens: HashMap<u32, i32>,
    dm_names: HashMap<String, u32>,
    loop_nodes: HashMap<u32, Vec<u32>>,
    bound_nodes: HashMap<u32, Vec<u32>>,
    dm_nodes: HashMap<u32, Vec<u32>>,
    table: MountTable,
    /// The namespace of a first guest, referenced for the life of the instance.
    root: NsId,
    /// Which region slot shows which namespace.
    slots: HashMap<NsId, u32>,
    free_slots: Vec<u32>,
    /// The root is the image, not the host's.
    image: bool,
    /// `first_stage` ran.
    first_stage: bool,
    /// first_stage's disks and logical partitions are there: an `@boot` instance.
    disks: bool,
    /// Their dm minors, `crate::firststage::LOGICAL` order.
    logical: Vec<u32>,
    /// By superblock: host directory, mounts of it. Goes with the last.
    tmpfs: HashMap<(u32, u32), (String, u32)>,
    /// FUSE superblocks (docs/12 §8.2): the session, mounts of it. The last one's going
    /// aborts the session, as `fuse_kill_sb_anon` → `fuse_abort_conn`.
    fuse: HashMap<(u32, u32), (Arc<crate::fuse::Conn>, u32)>,
    next_anon: u32,
    /// Nodes standing for a namespace, each with a reference to it.
    ns_nodes: HashMap<u32, NsId>,
    dirs: HashMap<u32, DirRef>,
    /// Ptys guests made through /dev/ptmx: devpts listings.
    ptys: crate::devpts::Ptys,
    /// The one devpts superblock, once mounted.
    devpts_dev: Option<(u32, u32)>,
    tunables: HashMap<String, String>,
    /// Open files of everything here that counts opens.
    opens: Vec<Weak<OpenFile>>,
    next_ino: u64,
    next_dir: u64,
}

pub struct Storage {
    pub fsfake: Arc<Mutex<crate::fsfake::FsFake>>,
    pub modules: Arc<crate::modules_io::Modules>,
    pub selinux: Arc<crate::selinuxfs::SeLinux>,
    pub cgroups: Arc<crate::cgroupfs::CgroupFs>,
    /// The instance's uevents and the devices they tell of (M3-14).
    pub uevents: Arc<crate::uevent_io::Uevents>,
    /// The goldfish graphics devices (M3-05); M3-06 puts the host backend behind them.
    pub gfx: Arc<crate::gfxdev::Gfx>,
    /// virtio-input evdev (M4-01): the App's touches and keys reach the guest here.
    pub input: Arc<crate::evdev::Input>,
    /// The battery the guest sees (M7-09): the App's last `battery` reading.
    pub battery: Arc<crate::battery::Battery>,
    /// The sound card (M8-01): `/dev/snd/controlC0`, `pcmC0D0p`, and the App's `appos.pcm`.
    pub snd: Arc<crate::snd::Snd>,
    /// Open mount tables (M3-15), each with the namespace it shows: an event of that
    /// namespace is one byte on its placeholder (`NODE_F_POLL_PRI`).
    mount_watch: Mutex<Vec<(NsId, Weak<OpenFile>)>>,
    vfs: Arc<Vfs>,
    guest_dir: PathBuf,
    store_dir: Option<PathBuf>,
    store_header: Option<String>,
    layout_facts: Option<Arc<appos_unpack::facts::LayoutFacts>>,
    firststage_layout: Arc<crate::firststage::FirstStageLayout>,
    store: OnceLock<Option<Store>>,
    state: Mutex<State>,
}

/// What `DmHost` asks of the devices below, and what it leaves to do after.
struct Host<'a> {
    image: bool,
    /// first_stage's disks are there (`FirstStageLayout::disks`).
    disks: bool,
    firststage: &'a crate::firststage::FirstStageLayout,
    loops: &'a mut Loops,
    opens: &'a mut HashMap<u32, i32>,
    names: &'a HashMap<String, u32>,
    cleared: Vec<u32>,
    last: Vec<u32>,
}

fn parse_dev(text: &str) -> Option<(u32, u32)> {
    let (major, minor) = text.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

fn blk_of_path(path: &str, names: &HashMap<String, u32>) -> Option<Blk> {
    let name = path.strip_prefix("/dev/block/")?;
    if let Some(id) = name.strip_prefix("loop") {
        return id.parse().ok().map(Blk::Loop);
    }
    if let Some(minor) = name.strip_prefix("dm-") {
        return minor.parse().ok().map(Blk::Dm);
    }
    names.get(name.strip_prefix("mapper/")?).copied().map(Blk::Dm)
}

impl DmHost for Host<'_> {
    fn find_dev(&self, text: &str) -> Option<(u32, u32)> {
        if self.image && (text=="/dev/block/vdc" || parse_dev(text)==Some((8,48))) { return Some((8,48)); }
        if self.disks {
            let named = text.strip_prefix("/dev/block/");
            let disk = self.firststage.disks.iter().find(|d| {
                parse_dev(text) == Some(d.dev) || named == Some(d.name.as_str())
            });
            if let Some(disk) = disk {
                return Some(disk.dev);
            }
        }
        let blk = match parse_dev(text) {
            Some(dev) => Blk::of(dev)?,
            None => blk_of_path(text, self.names)?,
        };
        let there = match blk {
            Blk::Loop(id) => self.loops.exists(id),
            Blk::Dm(minor) => self.opens.contains_key(&minor),
        };
        there.then(|| blk.dev())
    }

    fn hold(&mut self, dev: (u32, u32)) {
        match Blk::of(dev) {
            Some(Blk::Loop(id)) => {
                let _ = self.loops.open(id);
            }
            Some(Blk::Dm(minor)) => *self.opens.entry(minor).or_insert(0) += 1,
            None => {}
        }
    }

    fn release(&mut self, dev: (u32, u32)) {
        match Blk::of(dev) {
            Some(Blk::Loop(id)) => {
                if self.loops.release(id).is_some() {
                    self.cleared.push(id);
                }
            }
            Some(Blk::Dm(minor)) => {
                if let Some(count) = self.opens.get_mut(&minor) {
                    *count -= 1;
                    if *count == 0 {
                        self.last.push(minor);
                    }
                }
            }
            None => {}
        }
    }

    fn openers(&self, minor: u32) -> i32 {
        self.opens.get(&minor).copied().unwrap_or(0)
    }
}

fn host_open(path: &str, flags: i32) -> Result<OwnedFd, i32> {
    let path = CString::new(path).map_err(|_| libc::ENOENT)?;
    let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fd_path(fd: RawFd) -> String {
    std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn pread(fd: RawFd, out: &mut [u8], at: u64) -> Result<usize, i64> {
    let n = unsafe { libc::pread(fd, out.as_mut_ptr().cast(), out.len(), at as libc::off_t) };
    if n < 0 {
        return Err(-i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    Ok(n as usize)
}

fn pwrite(fd: RawFd, data: &[u8], at: u64) -> Result<usize, i64> {
    let n = unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), at as libc::off_t) };
    if n < 0 {
        return Err(-i64::from(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    Ok(n as usize)
}

/// A guest C string, `Ok(None)` for NULL.
fn guest_str(call: &Call, addr: u64) -> Result<Option<String>, i64> {
    if addr == 0 {
        return Ok(None);
    }
    let mut out = Vec::new();
    let mut at = addr;
    loop {
        let mut page = [0u8; PAGE as usize];
        let want = PAGE as u64 - at % PAGE as u64;
        let got = call.read_mem_short(at, &mut page[..want as usize]);
        if let Some(end) = page[..got].iter().position(|&b| b == 0) {
            out.extend_from_slice(&page[..end]);
            return String::from_utf8(out).map(Some).map_err(|_| err(libc::EINVAL));
        }
        if got == 0 {
            return Err(err(libc::EFAULT));
        }
        out.extend_from_slice(&page[..got]);
        at += got as u64;
        if out.len() >= MAX_PATH {
            return Err(err(libc::ENAMETOOLONG));
        }
    }
}

fn write_i32(call: &Call, addr: u64, value: i32) -> i64 {
    call.write_mem(addr, &value.to_le_bytes()).map_or_else(|e| e, |()| 0)
}

fn write_u64(call: &Call, addr: u64, value: u64) -> i64 {
    call.write_mem(addr, &value.to_le_bytes()).map_or_else(|e| e, |()| 0)
}

impl Storage {
    /// `/sys/block` itself (M3-15): one entry per block device of the instance, as the
    /// kernel lists it. init's MountHandler (`GetRootDisk`) walks it to find the disk a
    /// partition is under; without it the walk fails and no `dev.mnt.*` is set.
    fn sys_block_root(self: &Arc<Self>, st: &mut State) {
        let attrs = NodeAttrs {
            path: "/sys/block".into(),
            link: None,
            mode: libc::S_IFDIR | 0o755,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: SYSFS_DEV,
            ino: Self::ino(st),
            size: 0,
        };
        let ino = attrs.ino;
        let this = self.clone();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            let st = this.lock();
            let mut names = vec!["zram0".to_owned()];
            names.extend(st.loop_nodes.keys().map(|id| format!("loop{id}")));
            names.extend(st.dm_nodes.keys().map(|minor| format!("dm-{minor}")));
            if st.disks {
                names.extend(
                    sys_block_dirs(&this.firststage_layout)
                        .iter()
                        .filter_map(|dir| dir.strip_prefix("/sys/block/"))
                        .filter(|name| !name.contains('/'))
                        .map(str::to_owned),
                );
            }
            drop(st);
            names.sort();
            let mut entries = vec![DirEnt::new(".", ino, libc::DT_DIR), DirEnt::new("..", ino, libc::DT_DIR)];
            entries.extend(names.iter().map(|name| DirEnt::new(name, ino + 1, libc::DT_DIR)));
            Ok(Arc::new(DirFile { storage: this.clone(), entries, node: None, ext4: false }))
        };
        let _ = self.vfs.register(&attrs, Arc::new(open));
    }

    /// tracefs's `trace_marker` (M3-03). libcutils' atrace opens it in every process
    /// (zygote64 holds it from the start), and zygote's fork checks each fd it holds with
    /// fstat before anything else. The host's own file takes the App's writes but not its
    /// getattr (SELinux), so the guest's is ours: a sink, 0222 as atrace.rc leaves it,
    /// that takes every write and has nothing to read.
    fn trace_nodes(self: &Arc<Self>, st: &mut State) {
        let attrs = NodeAttrs {
            path: "/sys/kernel/tracing/trace_marker".into(),
            link: None,
            mode: libc::S_IFREG | 0o222,
            rdev: 0,
            uid: 0,
            gid: AID_READTRACEFS,
            flags: NODE_F_SYNC,
            dev: TRACEFS_DEV,
            ino: Self::ino(st),
            size: 0,
        };
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> { Ok(Arc::new(TraceMarker)) };
        let _ = self.vfs.register(&attrs, Arc::new(open));
    }

    fn fsfake_nodes(self: &Arc<Self>, st: &mut State) {
        crate::fsfake_io::register(&self.vfs, self.fsfake.clone());
        self.sys_block_root(st);
        let mut nodes=Vec::new();
        self.sys_dir(st, "/sys/block/zram0".into(), None, &mut nodes);
        for (name,attr) in [
            ("disksize",Attr::ZramDisksize), ("size",Attr::ZramSize),
            ("max_comp_streams",Attr::Tunable("1")),
            ("comp_algorithm",Attr::Tunable("lzo [lz4]")),
            ("backing_dev",Attr::Tunable("none")),
            ("mm_stat",Attr::Text("0 0 0 0 0 0 0 0 0")),
        ] { self.sys_node(st,format!("/sys/block/zram0/{name}"),attr,&mut nodes); }
    }

    /// first_stage's disks (M3-12): a node each, reading zeros and taking writes as `vdc`
    /// does, and the links ueventd made to them. Nothing reads them as a filesystem.
    fn disk_nodes(self: &Arc<Self>, st: &mut State) {
        let mut nodes = Vec::new();
        for path in sys_block_dirs(&self.firststage_layout) {
            self.sys_dir(st, path, None, &mut nodes);
        }
        for disk in &self.firststage_layout.disks {
            let size = disk.sectors * SECTOR;
            let attrs = NodeAttrs {
                path: format!("/dev/block/{}", disk.name),
                link: None,
                mode: libc::S_IFBLK | 0o600,
                rdev: mkdev(disk.dev.0, disk.dev.1),
                uid: 0,
                gid: 0,
                flags: NODE_F_SYNC,
                dev: DEVTMPFS_DEV,
                ino: Self::ino(st),
                size,
            };
            let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> { Ok(Arc::new(PlainDisk { size })) };
            let _ = self.vfs.register(&attrs, Arc::new(open));
        }
        for (path, target) in &self.firststage_layout.links {
            let attrs = NodeAttrs {
                path: path.clone(),
                size: target.len() as u64,
                link: Some(target.clone()),
                mode: libc::S_IFLNK | 0o777,
                rdev: 0,
                uid: 0,
                gid: 0,
                flags: NODE_F_SYNC,
                dev: DEVTMPFS_DEV,
                ino: Self::ino(st),
            };
            let open = |_flags: u32| -> Result<Arc<dyn File>, i64> { Err(err(libc::ELOOP)) };
            let _ = self.vfs.register(&attrs, Arc::new(open));
        }
    }

    /// What first_stage_mount mounted besides `/` (M3-12): `/metadata` on its disk, a
    /// directory of the instance that outlives it, and the other logical partitions
    /// read-only, each its tree of the image.
    fn first_stage_mounts(self: &Arc<Self>, ns: NsId) -> Result<(), String> {
        let metadata = self.guest_dir().join("rw/metadata");
        fs::create_dir_all(&metadata).map_err(|e| format!("metadata dir: {e}"))?;
        let metadata = metadata.to_string_lossy().into_owned();
        if lget_meta(&metadata).is_none() {
            meta_set(&metadata, [libc::S_IFDIR | 0o755, 0, 0, 0]).map_err(|e| format!("metadata meta: {e}"))?;
        }
        let mut st = self.lock();
        let minors = st.logical.clone();
        let meta_dev = self.firststage_layout.metadata_dev.unwrap_or((253, 49));
        for (source, target, fstype, opts) in self.firststage_layout.mount_rows(&minors) {
            let mut flags = 0;
            let mut extra = String::new();
            for opt in opts.split(',') {
                match opt {
                    "ro" => flags |= MS_RDONLY,
                    "rw" => {}
                    "nosuid" => flags |= MS_NOSUID,
                    "nodev" => flags |= MS_NODEV,
                    "noatime" => flags |= MS_NOATIME,
                    "relatime" => flags |= MS_RELATIME,
                    other => {
                        extra.push(',');
                        extra.push_str(other);
                    }
                }
            }
            let (dev, backing) = match source.strip_prefix("/dev/block/dm-").and_then(|m| m.parse().ok()) {
                Some(minor) => (Blk::Dm(minor).dev(), Backing::Tree { key: target.clone(), payload: false }),
                None => (meta_dev, Backing::Host { dir: metadata.clone() }),
            };
            let spec = MountSpec { dev, source, fstype: fstype.into(), flags, backing, hidden: false, opts: extra };
            let r = self.mount_row(&mut st, ns, &target, spec);
            if r != 0 {
                return Err(format!("mount {target}: {r}"));
            }
        }
        Ok(())
    }

    /// `/data` on `vdc` (M3-12). The disk holds a filesystem until a dm-default-key
    /// device on it is mounted, which is vold encrypting it in place on a first boot;
    /// from then on only that device does, and `vdc` itself reads as a bad superblock.
    /// Either way the filesystem is the instance's data directory.
    #[allow(clippy::too_many_arguments)]
    fn mount_data(
        self: &Arc<Self>,
        st: &mut State,
        ns: NsId,
        target: &str,
        source: String,
        flags: u64,
        dev: (u32, u32),
        raw: bool,
    ) -> i64 {
        let encrypted = self.guest_dir().join("rw/vdc-encrypted");
        if raw && encrypted.exists() {
            return err(libc::EINVAL);
        }
        let data = self.guest_dir().join("rw/data");
        if fs::create_dir_all(&data).is_err() {
            return err(libc::EIO);
        }
        let data = data.to_string_lossy().into_owned();
        if lget_meta(&data).is_none() && meta_set(&data, [libc::S_IFDIR | 0o771, 1000, 1000, 0]).is_err() {
            return err(libc::EIO);
        }
        let spec = MountSpec {
            dev,
            source,
            fstype: "ext4".into(),
            flags: kept_flags(flags),
            backing: Backing::Host { dir: data },
            hidden: false,
            opts: String::new(),
        };
        let r = self.mount_row(st, ns, target, spec);
        if r == 0 && !raw {
            if fs::write(&encrypted, b"").is_err() {
                return err(libc::EIO);
            }
            self.fsfake.lock().expect("fsfake").vdc_fs = false;
        }
        r
    }

    /// A dm device that is one default-key target on `vdc`: vold's `userdata`.
    fn on_vdc(st: &State, minor: u32) -> bool {
        matches!(st.dm.live_targets(minor), Some([t]) if t.kind == "default-key" && t.devs.first() == Some(&(8, 48)))
    }

    /// Paths already walked by the shim. Only host-backed rows yield a host name.
    pub fn fs_path(&self, ns: NsId, path: &str) -> Result<(u32,Option<String>,u64),i32> {
        if self.vfs.node_id(path).is_some() {
            if path=="/dev/block/zram0" { return Ok((libc::S_IFBLK,None,self.fsfake.lock().expect("fsfake").zram.disksize)); }
            if path=="/dev/block/vdc" { return Ok((libc::S_IFBLK,None,8u64<<30)); }
            return Ok((if path.starts_with("/dev/block/") {libc::S_IFBLK} else {libc::S_IFCHR},None,0));
        }
        let st=self.lock();
        let m=st.table.find(ns,path).ok_or(libc::ENOENT)?;
        match &m.backing {
            Backing::Host {dir} => {
                let host=format!("{}{}",dir.trim_end_matches('/'), &path[m.target.trim_end_matches('/').len()..]);
                let meta=fs::metadata(&host).map_err(|e|e.raw_os_error().unwrap_or(libc::ENOENT))?;
                use std::os::unix::fs::MetadataExt;
                let mode=lget_meta(&host).map_or(meta.mode(),|b|u32::from_le_bytes(b[..4].try_into().unwrap()));
                Ok((mode,Some(host),meta.len()))
            }
            Backing::Tree {key,payload} => {
                let rest=&path[m.target.trim_end_matches('/').len()..];
                let name=format!("{}{}",key.trim_end_matches('/'),rest);
                let entry=self.store().and_then(|s|s.entry(&name)).filter(|e|e.payload==*payload).ok_or(libc::ENOENT)?;
                Ok((entry.st_mode(),None,entry.size))
            }
            _=>Err(libc::ENOENT),
        }
    }
    pub fn fs_mounted_source(&self, ns: NsId, path: &str)->bool {
        self.lock().table.rows(ns).iter().any(|m|m.source==path)
    }

    pub fn new(vfs: Arc<Vfs>) -> Arc<Storage> {
        // M5-09 / M9-04: use the verified store checked at startup under APPOS_GUEST_DIR.
        if let Some(vs) = crate::storecheck::current_store() {
            let guest = crate::storecheck::guest_dir();
            let layout = Arc::new(vs.layout.clone());
            return Storage::with_guest(
                vfs,
                guest,
                Some(vs.dir.clone()),
                Some(vs.header.clone()),
                Some(layout),
            );
        }
        let (guest, store) = crate::storecheck::current_dir_store();
        let loaded = store.as_deref().and_then(crate::storecheck::load_unverified_layout);
        let (layout, header) = match loaded {
            Some((l, h)) => (Some(Arc::new(l)), Some(h)),
            None => (None, None),
        };
        Storage::with_guest(vfs, guest, store, header, layout)
    }

    pub fn with_store(vfs: Arc<Vfs>, store_dir: PathBuf) -> Arc<Storage> {
        let guest = store_dir
            .parent()
            .map_or_else(crate::storecheck::guest_dir, PathBuf::from);
        let (layout, header) = match crate::storecheck::load_unverified_layout(&store_dir) {
            Some((l, h)) => (Some(Arc::new(l)), Some(h)),
            None => (None, None),
        };
        Storage::with_guest(vfs, guest, Some(store_dir), header, layout)
    }

    fn with_guest(
        vfs: Arc<Vfs>,
        guest_dir: PathBuf,
        store_dir: Option<PathBuf>,
        store_header: Option<String>,
        layout_facts: Option<Arc<appos_unpack::facts::LayoutFacts>>,
    ) -> Arc<Storage> {
        let firststage_layout = Arc::new(match layout_facts.as_deref() {
            Some(facts) => crate::firststage::FirstStageLayout::from_facts(facts),
            None => crate::firststage::FirstStageLayout::empty(),
        });
        let seed = MountSpec {
            dev: (0, 1),
            source: "/dev/root".into(),
            fstype: "ext4".into(),
            flags: MS_RDONLY | MS_RELATIME,
            backing: Backing::Pass { prefix: String::new() },
            hidden: false,
            opts: String::new(),
        };
        let (table, root) = MountTable::new(seed);
        // Beside the instance's tmpfs contents, and cleared with them: `tmpfs_root`.
        let pid = std::process::id().to_string();
        // One per Storage: tests make several in one process, and a truncate would pull
        // the page from under another's mapping.
        static STATUS_FILES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = STATUS_FILES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let status = guest_dir.join("tmpfs").join(pid).join(format!("selinux-status-{n}"));
        let selinux = crate::selinuxfs::SeLinux::new(vfs.clone(), Some(&status)).expect("selinux status page");
        let uevents = crate::uevent_io::Uevents::new(vfs.clone());
        let storage = Arc::new(Storage {
            fsfake: Arc::new(Mutex::new(crate::fsfake::FsFake::default())),
            modules: Arc::new(crate::modules_io::Modules::default()),
            selinux,
            cgroups: crate::cgroupfs::CgroupFs::new(vfs.clone()),
            battery: crate::battery::Battery::new(&uevents),
            uevents,
            gfx: crate::gfxdev::Gfx::new(vfs.clone()),
            input: crate::evdev::Input::new(),
            snd: crate::snd::Snd::new(),
            mount_watch: Mutex::new(Vec::new()),
            vfs,
            guest_dir,
            store_dir,
            store_header,
            layout_facts,
            firststage_layout,
            store: OnceLock::new(),
            state: Mutex::new(State {
                loops: LoopTable::new(PREALLOCATED_LOOPS),
                dm: DmTable::new(),
                dm_opens: HashMap::new(),
                dm_names: HashMap::new(),
                loop_nodes: HashMap::new(),
                bound_nodes: HashMap::new(),
                dm_nodes: HashMap::new(),
                table,
                root,
                slots: HashMap::from([(root, 0)]),
                free_slots: (1..SHM_NS_CAP as u32).rev().collect(),
                image: false,
                first_stage: false,
                disks: false,
                logical: Vec::new(),
                tmpfs: HashMap::new(),
                fuse: HashMap::new(),
                next_anon: 30,
                ns_nodes: HashMap::new(),
                dirs: HashMap::new(),
                tunables: HashMap::new(),
                opens: Vec::new(),
                next_ino: 0x1000,
                next_dir: 0,
                ptys: Default::default(),
                devpts_dev: None,
            }),
        });
        let weak = Arc::downgrade(&storage);
        storage.selinux.set_cil_source(Box::new(move || {
            weak.upgrade()?.image_file(crate::selinuxfs::PLAT_CIL)
        }));
        storage.control_node("/dev/loop-control", LOOP_CTRL_MINOR, ControlKind::Loop);
        storage.control_node("/dev/device-mapper", DM_CTRL_MINOR, ControlKind::Dm);
        let ashmem = NodeAttrs {
            path: "/dev/ashmem".into(),
            link: None,
            mode: libc::S_IFCHR | 0o666,
            rdev: mkdev(10, 125),
            uid: 0,
            gid: 0,
            flags: 0,
            dev: DEVTMPFS_DEV,
            ino: 0x17d, // 125 + 0x100, distinct from both misc control nodes.
            size: 0,
        };
        let open = |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(crate::ashmem::Ashmem::new()))
        };
        storage.vfs.register(&ashmem, Arc::new(open)).expect("ashmem node");
        storage.gfx.register();
        crate::kmsg::register_hvc(&storage.vfs);
        crate::kmsg::register_bt(&storage.vfs);
        crate::fuse::register(&storage.vfs);
        for dev in crate::uevent_io::standard(DM_CTRL_MINOR, LOOP_CTRL_MINOR) {
            storage.uevents.add(dev);
        }
        storage.input.register(&storage.vfs, &storage.uevents);
        storage.battery.register(&storage.vfs, &storage.uevents);
        storage.snd.register(&storage.vfs, &storage.uevents);
        let mut st = storage.lock();
        for id in st.loops.ids() {
            storage.add_loop_nodes(&mut st, id);
        }
        storage.publish(&st, root);
        drop(st);
        storage
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("storage")
    }

    /// A file of the image, whole.
    pub fn image_file(&self, path: &str) -> Option<Vec<u8>> {
        let store = self.store()?;
        let entry = store.entry(path).filter(|e| e.kind == crate::apexstore::Kind::File && !e.payload)?;
        let hash = &entry.target;
        fs::read(store.dir().join("blobs").join(hash.get(..2)?).join(hash)).ok()
    }

    /// Read once: the store is laid down before an instance starts and never changes.
    fn store(&self) -> Option<&Store> {
        let dir = self.store_dir.as_ref()?;
        self.store
            .get_or_init(|| match Store::load(dir) {
                Ok(store) => {
                    let dir = fs::canonicalize(store.dir()).unwrap_or_else(|_| store.dir().to_owned());
                    if self.vfs.publish_index(&store.index_bytes(), &dir.to_string_lossy()).is_err() {
                        eprintln!("appos-kernel: the index does not fit");
                        return None;
                    }
                    Some(store)
                }
                Err(error) => {
                    eprintln!("appos-kernel: store {}: {error}", dir.display());
                    None
                }
            })
            .as_ref()
    }

    fn control_node(self: &Arc<Self>, path: &str, minor: u32, kind: ControlKind) {
        let this = self.clone();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(Control { storage: this.clone(), kind }))
        };
        let attrs = NodeAttrs {
            path: path.into(),
            link: None,
            mode: libc::S_IFCHR | 0o600,
            rdev: mkdev(MISC_MAJOR, minor),
            uid: 0,
            gid: 0,
            flags: 0,
            dev: DEVTMPFS_DEV,
            ino: u64::from(minor) + 0x100,
            size: 0,
        };
        self.vfs.register(&attrs, Arc::new(open)).expect("control node");
    }

    fn ino(st: &mut State) -> u64 {
        st.next_ino += 1;
        st.next_ino
    }

    fn block_node(self: &Arc<Self>, st: &mut State, path: &str, blk: Blk, nodes: &mut Vec<u32>) {
        let dev = blk.dev();
        let attrs = NodeAttrs {
            path: path.into(),
            link: None,
            mode: libc::S_IFBLK | 0o600,
            rdev: mkdev(dev.0, dev.1),
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: DEVTMPFS_DEV,
            ino: Self::ino(st),
            size: 0,
        };
        let this = self.clone();
        let open = BlockNode { storage: this, blk };
        if let Ok(node) = self.vfs.register(&attrs, Arc::new(open)) {
            nodes.push(node);
        }
    }

    fn sys_node(self: &Arc<Self>, st: &mut State, path: String, attr: Attr, nodes: &mut Vec<u32>) {
        let mode = if matches!(attr, Attr::Tunable(_) | Attr::ZramDisksize) { 0o644 } else { 0o444 };
        let attrs = NodeAttrs {
            path: path.clone(),
            link: None,
            mode: libc::S_IFREG | mode,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: SYSFS_DEV,
            ino: Self::ino(st),
            size: 4096,
        };
        let this = self.clone();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            Ok(Arc::new(SysFile { storage: this.clone(), key: path.clone(), attr: attr.clone() }))
        };
        if let Ok(node) = self.vfs.register(&attrs, Arc::new(open)) {
            nodes.push(node);
        }
    }

    /// A directory of sysfs. Only what asks for it by name needs it, so it has no entries
    /// unless `list` says.
    fn sys_dir(self: &Arc<Self>, st: &mut State, path: String, list: Option<u32>, nodes: &mut Vec<u32>) {
        let attrs = NodeAttrs {
            path,
            link: None,
            mode: libc::S_IFDIR | 0o755,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: SYSFS_DEV,
            ino: Self::ino(st),
            size: 0,
        };
        let ino = attrs.ino;
        let this = self.clone();
        let open = move |_flags: u32| -> Result<Arc<dyn File>, i64> {
            let mut names = vec![DirEnt::new(".", ino, libc::DT_DIR), DirEnt::new("..", ino, libc::DT_DIR)];
            if let Some(minor) = list {
                let st = this.lock();
                for target in st.dm.live_targets(minor).unwrap_or(&[]) {
                    for &dev in &target.devs {
                        if let Some(name) = blk_name(&this.firststage_layout, dev) {
                            names.push(DirEnt::new(&name, ino + 1, libc::DT_LNK));
                        }
                    }
                }
            }
            Ok(Arc::new(DirFile { storage: this.clone(), entries: names, node: None, ext4: false }))
        };
        if let Ok(node) = self.vfs.register(&attrs, Arc::new(open)) {
            nodes.push(node);
        }
    }

    fn queue_nodes(self: &Arc<Self>, st: &mut State, blk: Blk, nodes: &mut Vec<u32>) {
        let base = format!("/sys/block/{}", blk.name());
        self.sys_node(st, format!("{base}/queue/read_ahead_kb"), Attr::Tunable("128"), nodes);
        self.sys_node(st, format!("{base}/queue/nr_requests"), Attr::Tunable("128"), nodes);
        self.sys_node(st, format!("{base}/queue/scheduler"), Attr::Tunable("none"), nodes);
        self.sys_node(st, format!("{base}/size"), Attr::Size(blk), nodes);
        self.sys_node(st, format!("{base}/ro"), Attr::Ro(blk), nodes);
    }

    fn add_loop_nodes(self: &Arc<Self>, st: &mut State, id: u32) {
        let mut nodes = Vec::new();
        self.block_node(st, &format!("/dev/block/loop{id}"), Blk::Loop(id), &mut nodes);
        self.queue_nodes(st, Blk::Loop(id), &mut nodes);
        st.loop_nodes.insert(id, nodes);
        let (major, minor) = Blk::Loop(id).dev();
        self.uevents.add(crate::uevent_io::disk(&format!("loop{id}"), major, minor));
    }

    fn remove_nodes(&self, nodes: Option<Vec<u32>>) {
        for node in nodes.into_iter().flatten() {
            self.vfs.unregister(node);
        }
    }

    fn drop_loop_nodes(&self, st: &mut State, id: u32) {
        self.uevents.remove(&format!("{}/block/loop{id}", crate::uevent_io::VIRTUAL));
        self.remove_nodes(st.loop_nodes.remove(&id));
        self.remove_nodes(st.bound_nodes.remove(&id));
        st.tunables.retain(|key, _| !key.starts_with(&format!("/sys/block/loop{id}/")));
    }

    /// `loop_sysfs_init`: `/sys/block/loopN/loop` is there exactly while the device is
    /// bound, and apexd's `LOOP_CTL_ADD` loop reads it that way.
    fn add_bound_nodes(self: &Arc<Self>, st: &mut State, id: u32) {
        let base = format!("/sys/block/loop{id}/loop");
        let mut nodes = Vec::new();
        self.sys_dir(st, base.clone(), None, &mut nodes);
        self.sys_node(st, format!("{base}/backing_file"), Attr::BackingFile(id), &mut nodes);
        self.sys_node(st, format!("{base}/offset"), Attr::Offset(id), &mut nodes);
        self.sys_node(st, format!("{base}/sizelimit"), Attr::SizeLimit(id), &mut nodes);
        self.sys_node(st, format!("{base}/autoclear"), Attr::LoFlag(id, LO_FLAGS_AUTOCLEAR), &mut nodes);
        self.sys_node(st, format!("{base}/partscan"), Attr::LoFlag(id, LO_FLAGS_PARTSCAN), &mut nodes);
        self.sys_node(st, format!("{base}/dio"), Attr::LoFlag(id, LO_FLAGS_DIRECT_IO), &mut nodes);
        st.bound_nodes.insert(id, nodes);
    }

    fn loop_cleared(&self, st: &mut State, id: u32) {
        self.remove_nodes(st.bound_nodes.remove(&id));
    }

    fn settle(&self) {
        let files: Vec<_> = {
            let mut st = self.lock();
            st.opens.retain(|file| file.strong_count() > 0);
            st.opens.iter().filter_map(Weak::upgrade).collect()
        };
        for file in &files {
            self.vfs.settle(file);
        }
    }

    fn apply(self: &Arc<Self>, st: &mut State, events: Vec<DmEvent>) {
        for event in events {
            match event {
                DmEvent::Created { minor, name, uuid } => {
                    let mut nodes = Vec::new();
                    let blk = Blk::Dm(minor);
                    self.block_node(st, &format!("/dev/block/dm-{minor}"), blk, &mut nodes);
                    self.block_node(st, &format!("/dev/block/mapper/{name}"), blk, &mut nodes);
                    if !uuid.is_empty() {
                        self.block_node(st, &format!("/dev/block/mapper/by-uuid/{uuid}"), blk, &mut nodes);
                    }
                    self.queue_nodes(st, blk, &mut nodes);
                    let base = format!("/sys/block/dm-{minor}");
                    self.sys_node(st, format!("{base}/dm/name"), Attr::DmName(minor), &mut nodes);
                    self.sys_node(st, format!("{base}/dm/uuid"), Attr::DmUuid(minor), &mut nodes);
                    self.sys_node(st, format!("{base}/dm/suspended"), Attr::DmSuspended(minor), &mut nodes);
                    self.sys_dir(st, format!("{base}/slaves"), Some(minor), &mut nodes);
                    st.dm_nodes.insert(minor, nodes);
                    st.dm_opens.insert(minor, 0);
                    st.dm_names.insert(name, minor);
                    let (major, minor) = blk.dev();
                    self.uevents.add(crate::uevent_io::disk(&format!("dm-{minor}"), major, minor));
                }
                // dm_resume: dm_kobject_uevent(KOBJ_CHANGE), which ueventd takes for its links.
                DmEvent::Activated { minor } => {
                    self.uevents.change(&format!("{}/block/dm-{minor}", crate::uevent_io::VIRTUAL));
                }
                DmEvent::Removed { minor, name, .. } => {
                    self.uevents.remove(&format!("{}/block/dm-{minor}", crate::uevent_io::VIRTUAL));
                    self.remove_nodes(st.dm_nodes.remove(&minor));
                    st.dm_opens.remove(&minor);
                    st.dm_names.remove(&name);
                    st.tunables.retain(|key, _| !key.starts_with(&format!("/sys/block/dm-{minor}/")));
                }
            }
        }
    }

    /// Runs `f` on the dm table with the devices below it, then whatever that freed.
    fn with_dm<R>(
        self: &Arc<Self>,
        st: &mut State,
        f: impl FnOnce(&mut DmTable, &mut Host, &mut Vec<DmEvent>) -> R,
    ) -> R {
        let mut events = Vec::new();
        let mut host = Host {
            image: st.image,
            disks: st.disks,
            firststage: &self.firststage_layout,
            loops: &mut st.loops,
            opens: &mut st.dm_opens,
            names: &st.dm_names,
            cleared: Vec::new(),
            last: Vec::new(),
        };
        let result = f(&mut st.dm, &mut host, &mut events);
        // A deferred remove lets go of what its table held, which may end another.
        while let Some(minor) = host.last.pop() {
            st.dm.last_close(minor, &mut host, &mut events);
        }
        let cleared = std::mem::take(&mut host.cleared);
        for id in cleared {
            self.loop_cleared(st, id);
        }
        self.apply(st, events);
        result
    }

    fn hold(&self, st: &mut State, blk: Blk) -> Result<(), i32> {
        match blk {
            Blk::Loop(id) => st.loops.open(id),
            Blk::Dm(minor) => {
                let count = st.dm_opens.get_mut(&minor).ok_or(libc::ENXIO)?;
                *count += 1;
                Ok(())
            }
        }
    }

    fn release(self: &Arc<Self>, st: &mut State, blk: Blk) {
        match blk {
            Blk::Loop(id) => {
                if st.loops.release(id).is_some() {
                    self.loop_cleared(st, id);
                }
            }
            Blk::Dm(minor) => {
                let last = st.dm_opens.get_mut(&minor).is_some_and(|count| {
                    *count -= 1;
                    *count == 0
                });
                if last {
                    self.with_dm(st, |dm, host, events| dm.last_close(minor, host, events));
                }
            }
        }
    }

    fn block_size(st: &State, blk: Blk) -> u64 {
        match blk {
            Blk::Loop(id) => st.loops.bound(id).map_or(0, |bound| bound.size()),
            Blk::Dm(minor) => st.dm.sectors(minor) * SECTOR,
        }
    }

    fn read_only(st: &State, blk: Blk) -> bool {
        match blk {
            Blk::Loop(id) => st.loops.bound(id).is_some_and(|bound| bound.read_only()),
            Blk::Dm(minor) => st.dm.is_read_only(minor),
        }
    }

    fn logical_block(st: &State, blk: Blk) -> u32 {
        match blk {
            Blk::Loop(id) => st.loops.bound(id).map_or(512, |bound| bound.block_size),
            Blk::Dm(_) => PAGE,
        }
    }

    /// Where `len` bytes at `pos` of a device really are: one file and a contiguous run
    /// of it, cut at the end of the run. `None` past the end. A run on a disk that is not
    /// a loop or dm device (`vdc`, first_stage's disks) has no file: it reads zeros and
    /// takes writes, as `vdc` itself does (M2-06).
    fn extent(st: &State, blk: Blk, pos: u64, len: u64) -> Option<(Result<Arc<BackingFile>, (u32, u32)>, u64, u64)> {
        let (mut blk, mut pos, mut len) = (blk, pos, len);
        for _ in 0..MAX_STACK {
            match blk {
                Blk::Loop(id) => {
                    let bound = st.loops.bound(id)?;
                    let size = bound.size();
                    if pos >= size {
                        return None;
                    }
                    return Some((Ok(bound.backing.file.clone()), bound.offset + pos, len.min(size - pos)));
                }
                Blk::Dm(minor) => {
                    let sector = pos / SECTOR;
                    let targets = st.dm.live_targets(minor)?;
                    let target =
                        targets.iter().find(|t| sector >= t.start && sector < t.start + t.len)?;
                    let start = if matches!(target.kind.as_str(), "linear" | "default-key") {
                        target.table.split_whitespace().nth(1)?.parse::<u64>().ok()?
                    } else {
                        0
                    };
                    let within = pos - target.start * SECTOR;
                    len = len.min(target.len * SECTOR - within);
                    pos = start * SECTOR + within;
                    let below = *target.devs.first()?;
                    match Blk::of(below) {
                        Some(next) => blk = next,
                        None => return Some((Err(below), pos, len)),
                    }
                }
            }
        }
        None
    }

    fn read_block(&self, blk: Blk, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let Some((file, at, len)) = Self::extent(&self.lock(), blk, pos, out.len() as u64) else {
            return Ok(0);
        };
        let file = match file {
            Ok(file) => file,
            Err(below) => {
                out[..len as usize].fill(0);
                // A dm device on vdc is the filesystem in the clear: vold's userdata.
                if below == (8, 48) {
                    crate::ext4fresh::read(crate::fsfake::VDC_SIZE, &crate::fsfake::VDC_UUID, at, &mut out[..len as usize]);
                }
                return Ok(len as usize);
            }
        };
        pread(file.fd.as_raw_fd(), &mut out[..len as usize], at)
    }

    fn write_block(&self, blk: Blk, pos: u64, data: &[u8]) -> Result<usize, i64> {
        let extent = {
            let st = self.lock();
            if Self::read_only(&st, blk) {
                return Err(err(libc::EPERM));
            }
            Self::extent(&st, blk, pos, data.len() as u64)
        };
        let Some((file, at, len)) = extent else { return Err(err(libc::ENOSPC)) };
        let Ok(file) = file else { return Ok(len as usize) };
        pwrite(file.fd.as_raw_fd(), &data[..len as usize], at)
    }

    fn block_ioctl(&self, blk: Blk, call: &Call, cmd: u64, arg: u64) -> i64 {
        let st = self.lock();
        let tunable = format!("/sys/block/{}/queue/read_ahead_kb", blk.name());
        match cmd {
            BLKGETSIZE64 => write_u64(call, arg, Self::block_size(&st, blk)),
            BLKGETSIZE => write_u64(call, arg, Self::block_size(&st, blk) / SECTOR),
            BLKSSZGET | BLKPBSZGET | BLKBSZGET | BLKIOMIN => {
                write_i32(call, arg, Self::logical_block(&st, blk) as i32)
            }
            BLKIOOPT | BLKALIGNOFF => write_i32(call, arg, 0),
            BLKROGET => write_i32(call, arg, i32::from(Self::read_only(&st, blk))),
            BLKFLSBUF if !identity::capable(call, CAP_SYS_ADMIN) => err(libc::EACCES),
            BLKFLSBUF => 0,
            BLKRAGET => {
                let kb = st.tunables.get(&tunable).and_then(|v| v.parse::<u64>().ok()).unwrap_or(128);
                write_u64(call, arg, kb * 2)
            }
            BLKRASET if !identity::capable(call, CAP_SYS_ADMIN) => err(libc::EACCES),
            BLKRASET => {
                drop(st);
                self.lock().tunables.insert(tunable, (arg / 2).to_string());
                0
            }
            _ => err(libc::ENOTTY),
        }
    }

    fn loop_control(self: &Arc<Self>, call: &Call, cmd: u64, arg: u64) -> i64 {
        let _ = call;
        self.settle();
        let mut st = self.lock();
        match cmd {
            LOOP_CTL_ADD => match st.loops.ctl_add(i64::from(arg as i32)) {
                Ok(id) => {
                    self.add_loop_nodes(&mut st, id);
                    i64::from(id)
                }
                Err(errno) => err(errno),
            },
            LOOP_CTL_REMOVE => match st.loops.ctl_remove(i64::from(arg as i32)) {
                Ok(id) => {
                    self.drop_loop_nodes(&mut st, id);
                    i64::from(id)
                }
                Err(errno) => err(errno),
            },
            LOOP_CTL_GET_FREE => {
                let (id, created) = st.loops.ctl_get_free();
                if created {
                    self.add_loop_nodes(&mut st, id);
                }
                i64::from(id)
            }
            _ => err(libc::ENOTTY),
        }
    }

    fn configure(self: &Arc<Self>, id: u32, of: &OpenFile, call: &Call, config: &LoopConfig) -> i64 {
        if (config.fd as i32) < 0 {
            return err(libc::EBADF);
        }
        let file = match call.guest_file(config.fd as i32) {
            Ok(file) => file,
            Err(errno) => return errno,
        };
        let mut sb: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut sb) } != 0 {
            return err(libc::EBADF);
        }
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        let writable = flags & libc::O_ACCMODE != libc::O_RDONLY;
        let path = fd_path(file.as_raw_fd());
        let again = if writable { libc::O_RDWR } else { libc::O_RDONLY };
        let own = host_open(&format!("/proc/self/fd/{}", file.as_raw_fd()), again).unwrap_or(file);
        let backing = LoopBacking {
            file: Arc::new(BackingFile { fd: own, path }),
            dev: sb.st_dev as u64,
            ino: sb.st_ino as u64,
            rdev: sb.st_rdev as u64,
            size: sb.st_size as u64,
            mode: sb.st_mode as u32,
            writable,
            direct: flags & libc::O_DIRECT != 0,
        };
        let mut st = self.lock();
        match st.loops.configure(id, backing, config, of.access() != libc::O_RDONLY) {
            Ok(()) => {
                self.add_bound_nodes(&mut st, id);
                0
            }
            Err((errno, _)) => err(errno),
        }
    }

    fn loop_ioctl(self: &Arc<Self>, id: u32, of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        self.settle();
        let may_change = of.access() != libc::O_RDONLY || identity::capable(call, CAP_SYS_ADMIN);
        match cmd {
            LOOP_SET_FD => {
                let config = LoopConfig { fd: arg as u32, block_size: 0, info: LoopInfo64::zeroed() };
                self.configure(id, of, call, &config)
            }
            LOOP_CONFIGURE => {
                let mut raw = [0u8; LoopConfig::SIZE];
                if let Err(errno) = call.read_mem(arg, &mut raw) {
                    return errno;
                }
                match LoopConfig::decode(&raw) {
                    Some(config) => self.configure(id, of, call, &config),
                    None => err(libc::EINVAL),
                }
            }
            LOOP_CHANGE_FD => err(libc::EINVAL),
            LOOP_CLR_FD => {
                let mut st = self.lock();
                match st.loops.clr_fd(id) {
                    Ok(Some(_)) => {
                        self.loop_cleared(&mut st, id);
                        0
                    }
                    Ok(None) => 0,
                    Err(errno) => err(errno),
                }
            }
            LOOP_SET_STATUS64 => {
                if !may_change {
                    return err(libc::EPERM);
                }
                let mut raw = [0u8; LoopInfo64::SIZE];
                if let Err(errno) = call.read_mem(arg, &mut raw) {
                    return errno;
                }
                let Some(info) = LoopInfo64::decode(&raw) else { return err(libc::EINVAL) };
                self.lock().loops.set_status(id, &info).map_or_else(err, |()| 0)
            }
            LOOP_GET_STATUS64 => {
                if arg == 0 {
                    return err(libc::EINVAL);
                }
                match self.lock().loops.get_status(id) {
                    Ok(info) => call.write_mem(arg, &info.encode()).map_or_else(|e| e, |()| 0),
                    Err(errno) => err(errno),
                }
            }
            LOOP_SET_CAPACITY | LOOP_SET_DIRECT_IO | LOOP_SET_BLOCK_SIZE if !may_change => err(libc::EPERM),
            LOOP_SET_CAPACITY => {
                if self.lock().loops.bound(id).is_some() {
                    0
                } else {
                    err(libc::ENXIO)
                }
            }
            LOOP_SET_DIRECT_IO => self.lock().loops.set_direct_io(id, arg != 0).map_or_else(err, |()| 0),
            LOOP_SET_BLOCK_SIZE => self.lock().loops.set_block_size(id, arg).map_or_else(err, |()| 0),
            _ => self.block_ioctl(Blk::Loop(id), call, cmd, arg),
        }
    }

    fn dm_ioctl(self: &Arc<Self>, call: &Call, cmd: u64, arg: u64) -> i64 {
        if !identity::capable(call, CAP_SYS_ADMIN) {
            return err(libc::EACCES);
        }
        let Some(nr) = dm_ioctl_nr(cmd) else { return err(libc::ENOTTY) };
        let mut raw = [0u8; 12];
        if let Err(errno) = call.read_mem(arg, &mut raw) {
            return errno;
        }
        let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().expect("4 bytes"));
        let mut version = [word(0), word(4), word(8)];
        let checked = DmTable::check_version(&mut version);
        for (i, word) in version.iter().enumerate() {
            raw[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        if let Err(errno) = call.write_mem(arg, &raw) {
            return errno;
        }
        if let Err(errno) = checked {
            return err(errno);
        }
        if nr == DM_VERSION_CMD {
            return 0;
        }
        let mut head = [0u8; DmIoctl::DATA_OFFSET];
        if let Err(errno) = call.read_mem(arg, &mut head) {
            return errno;
        }
        let Some(header) = DmIoctl::decode(&head) else { return err(libc::EINVAL) };
        let size = header.data_size as usize;
        if size < DmIoctl::DATA_OFFSET {
            return err(libc::EINVAL);
        }
        if size > MAX_DM_PARAM {
            return err(libc::ENOMEM);
        }
        let mut param = vec![0u8; size];
        if let Err(errno) = call.read_mem(arg, &mut param) {
            return errno;
        }
        self.settle();
        let reply = {
            let mut st = self.lock();
            self.with_dm(&mut st, |dm, host, events| dm.ioctl(nr, &param, host, events))
        };
        match reply {
            Ok(bytes) => call.write_mem(arg, &bytes).map_or_else(|e| e, |()| 0),
            Err(errno) => err(errno),
        }
    }

    /// The payload a device shows, as its tree in the store. Mounting is the moment the
    /// kernel would read the superblock, so this is where a device that holds no filesystem
    /// we know fails, with what a bad superblock gets.
    fn payload_of(&self, st: &State, blk: Blk) -> Result<String, i32> {
        let mut blk = blk;
        for _ in 0..MAX_STACK {
            match blk {
                Blk::Dm(minor) => {
                    let targets = st.dm.live_targets(minor).ok_or(libc::EINVAL)?;
                    let [target] = targets else { return Err(libc::EINVAL) };
                    if target.kind == "linear" && target.table.split_whitespace().nth(1) != Some("0") {
                        return Err(libc::EINVAL);
                    }
                    blk = target.devs.first().copied().and_then(Blk::of).ok_or(libc::EINVAL)?;
                }
                Blk::Loop(id) => {
                    let bound = st.loops.bound(id).ok_or(libc::EINVAL)?;
                    let apex = self.store().and_then(|s| s.identify(&bound.backing.file.path));
                    let apex = apex.ok_or(libc::EINVAL)?;
                    let covers = bound.sizelimit == 0 || bound.sizelimit >= apex.payload_size;
                    if bound.offset != apex.payload_off || !covers {
                        return Err(libc::EINVAL);
                    }
                    return Ok(apex.root.clone());
                }
            }
        }
        Err(libc::EINVAL)
    }

    /// One row a walk can reach. `loader/shim/proto.h`, Views.
    fn row_of(m: &Mount) -> NsRow {
        let (kind, back, extra) = match &m.backing {
            Backing::Pass { prefix } => (ROW_PASS, prefix.clone(), 0),
            Backing::Host { dir } => (ROW_HOST, dir.clone(), 0),
            Backing::Tree { key, payload } => (ROW_TREE, key.clone(), if *payload { ROW_F_PAYLOAD } else { 0 }),
            Backing::Nodes => (ROW_NODES, String::new(), 0),
        };
        let mut flags = extra;
        match m.fstype.as_str() {
            "selinuxfs" => flags |= ROW_F_SELINUXFS,
            "cgroup" => flags |= ROW_F_CGROUP,
            "cgroup2" => flags |= ROW_F_CGROUP2,
            "devpts" => flags |= ROW_F_DEVPTS,
            "bpf" => flags |= ROW_F_BPF,
            "fuse" => flags |= ROW_F_FUSE,
            _ => {}
        }
        for (bit, flag) in [
            (MS_RDONLY, ROW_F_RDONLY),
            (MS_NOSUID, ROW_F_NOSUID),
            (MS_NODEV, ROW_F_NODEV),
            (MS_NOEXEC, ROW_F_NOEXEC),
        ] {
            if m.flags & bit != 0 {
                flags |= flag;
            }
        }
        NsRow {
            target: m.target.clone(),
            back,
            id: m.id,
            kind,
            flags,
            dev: new_encode_dev(m.dev.0, m.dev.1) as u32,
        }
    }

    fn publish(&self, st: &State, ns: NsId) {
        let Some(&slot) = st.slots.get(&ns) else { return };
        // Taken once: each owned path below would otherwise walk the table twice (M4-03).
        let visible = st.table.visible(ns);
        let mut rows: Vec<NsRow> = visible.iter().map(|m| Self::row_of(m)).collect();
        // Trees the service owns to the last name, whatever the host has at those paths.
        let image_owned = IMAGE_OWNED.into_iter().filter(|_| st.image).map(|p| (p, 0));
        let image_absent = IMAGE_ABSENT.into_iter().filter(|_| st.image).map(|p| (p, ROW_F_ABSENT));
        for (path, flags) in OWNED.into_iter().map(|p| (p, 0)).chain(image_owned).chain(image_absent) {
            let covered = MountTable::find_in(&visible, path).is_some_and(|m| matches!(m.backing, Backing::Pass { .. }));
            if covered && MountTable::at_in(&visible, path).is_none() {
                rows.push(NsRow {
                    target: path.into(),
                    back: String::new(),
                    id: 0,
                    kind: ROW_NODES,
                    flags,
                    dev: 0,
                });
            }
        }
        if self.vfs.publish_ns(slot as usize, st.table.inode(ns), &rows).is_err() {
            eprintln!("appos-kernel: namespace {ns}: {} rows do not fit", rows.len());
        }
    }

    /// What every change of the table brings: devices held and let go, filesystems that
    /// went with their last mount, and the views that show it.
    fn commit(self: &Arc<Self>, st: &mut State, change: Change) {
        self.notify_mounts(&change.events);
        for id in &change.added {
            let Some(dev) = st.table.get(*id).map(|m| m.dev) else { continue };
            if let Some(blk) = Blk::of(dev) {
                if self.hold(st, blk).is_err() {
                    eprintln!("appos-kernel: no device under mount {id}");
                }
            }
            if let Some(tmp) = st.tmpfs.get_mut(&dev) {
                tmp.1 += 1;
            }
            if let Some(fuse) = st.fuse.get_mut(&dev) {
                fuse.1 += 1;
            }
        }
        for row in &change.removed {
            let id = row.id;
            // Never opened means its guest died between the two calls, and nobody else can.
            let unopened: Vec<u32> = st
                .dirs
                .iter()
                .filter(|(_, dir)| dir.mount == id && !dir.opened)
                .map(|(&node, _)| node)
                .collect();
            for node in unopened {
                st.dirs.remove(&node);
                self.vfs.unregister(node);
            }
            if let Some(blk) = Blk::of(row.dev) {
                self.release(st, blk);
            }
            let last = st.tmpfs.get_mut(&row.dev).is_some_and(|tmp| {
                tmp.1 -= 1;
                tmp.1 == 0
            });
            if last {
                if let Some((dir, _)) = st.tmpfs.remove(&row.dev) {
                    let _ = fs::remove_dir_all(dir);
                }
            }
            let last = st.fuse.get_mut(&row.dev).is_some_and(|fuse| {
                fuse.1 -= 1;
                fuse.1 == 0
            });
            if last {
                if let Some((conn, _)) = st.fuse.remove(&row.dev) {
                    conn.abort();
                }
            }
        }
        for ns in change.touched {
            self.publish(st, ns);
        }
    }

    fn mount_new(
        self: &Arc<Self>,
        ns: NsId,
        source: Option<String>,
        walked: &str,
        target: &str,
        fstype: Option<String>,
        flags: u64,
        data: Option<String>,
    ) -> i64 {
        let Some(fstype) = fstype else { return err(libc::EINVAL) };
        if fstype != "ext4" {
            return self.mount_pseudo(ns, source, target, fstype, flags, data);
        }
        let Some(source) = source else { return err(libc::EINVAL) };
        self.settle();
        let mut st = self.lock();
        let name = if walked.is_empty() { clean(&source) } else { walked.to_owned() };
        if st.image && name == "/dev/block/vdc" {
            return self.mount_data(&mut st, ns, target, source, flags, (8, 48), true);
        }
        if let Some(Blk::Dm(minor)) = blk_of_path(&name, &st.dm_names) {
            if st.dm.exists(minor) && Self::on_vdc(&st, minor) {
                return self.mount_data(&mut st, ns, target, source, flags, (DM_MAJOR, minor), false);
            }
        }
        let Some(blk) = blk_of_path(&name, &st.dm_names) else {
            return if self.vfs.node_id(&name).is_some() { err(libc::ENOTBLK) } else { err(libc::ENOENT) };
        };
        let there = match blk {
            Blk::Loop(id) => st.loops.exists(id),
            Blk::Dm(minor) => st.dm.exists(minor),
        };
        if !there {
            return err(libc::ENOENT);
        }
        let key = match self.payload_of(&st, blk) {
            Ok(tree) => tree,
            Err(errno) => return err(errno),
        };
        if flags & MS_RDONLY == 0 {
            return err(libc::EACCES);
        }
        let spec = MountSpec {
            dev: blk.dev(),
            source,
            fstype,
            flags: kept_flags(flags),
            backing: Backing::Tree { key, payload: true },
            hidden: false,
            opts: String::new(),
        };
        self.mount_row(&mut st, ns, target, spec)
    }

    fn mount_row(self: &Arc<Self>, st: &mut State, ns: NsId, target: &str, spec: MountSpec) -> i64 {
        if st.table.visible(ns).len() + 4 >= NS_ROWS {
            return err(libc::ENOMEM);
        }
        match st.table.mount(ns, target, spec) {
            Ok(change) => {
                self.commit(st, change);
                0
            }
            Err(errno) => err(errno),
        }
    }

    /// A filesystem with no device. Only on the image: with no image the host's root is
    /// the guest's, and the host's own /proc and /sys are already there.
    fn mount_pseudo(
        self: &Arc<Self>,
        ns: NsId,
        source: Option<String>,
        target: &str,
        fstype: String,
        flags: u64,
        data: Option<String>,
    ) -> i64 {
        let mut st = self.lock();
        if !st.image {
            return err(libc::ENODEV);
        }
        let mut fstype = fstype;
        let mut opts = String::new();
        let (backing, dev) = match fstype.as_str() {
            "tmpfs" => match self.tmpfs_new(&mut st, data.as_deref()) {
                Ok(made) => made,
                Err(errno) => return err(errno),
            },
            "proc" => (Backing::Pass { prefix: "/proc".into() }, Self::anon_dev(&mut st)),
            // bpf_fill_super: a fresh superblock per mount, its root S_ISVTX|0777 unless
            // mode= says otherwise. Pins are its files (`loader/shim/proto.h`, bpf).
            "bpf" => match self.tmpfs_new(&mut st, data.as_deref()) {
                Ok(made) => made,
                Err(errno) => return err(errno),
            },
            "sysfs" => (Backing::Pass { prefix: "/sys".into() }, Self::anon_dev(&mut st)),
            "binder" => (Backing::Nodes, Self::anon_dev(&mut st)),
            // One instance, the host's: every devpts mount is the same superblock, with
            // the options first_stage_init's leaves (AVD mountinfo). Options given are
            // the host's to have, and it takes none from us.
            "devpts" => {
                opts = ",mode=600,ptmxmode=000".into();
                let dev = match st.devpts_dev {
                    Some(dev) => dev,
                    None => {
                        let dev = Self::anon_dev(&mut st);
                        st.devpts_dev = Some(dev);
                        dev
                    }
                };
                (Backing::Pass { prefix: "/dev/pts".into() }, dev)
            }
            "selinuxfs" => {
                let dev = self.selinux.dev().unwrap_or_else(|| Self::anon_dev(&mut st));
                match self.selinux.mount(target, &self.tmpfs_root(), dev) {
                    Ok((dir, dev)) => (Backing::Host { dir }, dev),
                    Err(errno) => return err(errno),
                }
            }
            "cgroup" | "cgroup2" | "cpuset" => {
                let fresh = Self::anon_dev(&mut st);
                match self.cgroups.mount(&fstype, data.as_deref(), &self.tmpfs_root(), fresh) {
                    Ok(made) => {
                        fstype = made.fstype.into();
                        opts = made.opts;
                        (Backing::Host { dir: made.dir }, made.dev)
                    }
                    Err(errno) => return err(errno),
                }
            }
            _ => return err(libc::ENODEV),
        };
        let spec = MountSpec {
            dev,
            source: source.unwrap_or_else(|| "none".into()),
            fstype,
            flags: kept_flags(flags),
            backing,
            hidden: false,
            opts,
        };
        self.mount_row(&mut st, ns, target, spec)
    }

    /// `mount -t fuse` (docs/12 §8.2): the handshake is real, the data plane is direct.
    /// The session behind `fd=` gets its FUSE_INIT (`crate::fuse`); the mount is a view
    /// of `FUSE_LOWER` as the mounter sees it, which the VFS reaches without the daemon.
    /// The one FUSE filesystem of the image is vold's emulated volume, whose daemon
    /// (MediaProvider) serves exactly that directory.
    fn mount_fuse(
        self: &Arc<Self>,
        call: &Call,
        ns: NsId,
        source: Option<String>,
        target: &str,
        flags: u64,
        data: Option<String>,
    ) -> i64 {
        let opts = match crate::fuse::MountOpts::parse(data.as_deref().unwrap_or("")) {
            Ok(opts) => opts,
            Err(errno) => return err(errno),
        };
        if !self.lock().image {
            return err(libc::ENODEV);
        }
        // Not a directory on a host-backed mount: nothing a view could show.
        let Some(lower) = self.host_of(ns, FUSE_LOWER) else { return err(libc::ENODEV) };
        let conn = match crate::fuse::attach(&self.vfs, call, opts.fd, target) {
            Ok(conn) => conn,
            Err(errno) => return err(errno),
        };
        let mut st = self.lock();
        let dev = Self::anon_dev(&mut st);
        st.fuse.insert(dev, (conn.clone(), 0));
        crate::fuse::media().add_lower(&lower);
        // `show_sb_opts` then `fuse_show_options`, as the AVD shows vold's mount
        // (`rw,lazytime,user_id=0,group_id=0,allow_other`; M7-11's list).
        let lazy = if flags & MS_LAZYTIME_ != 0 { ",lazytime" } else { "" };
        let spec = MountSpec {
            dev,
            source: source.unwrap_or_else(|| "/dev/fuse".into()),
            fstype: "fuse".into(),
            flags: kept_flags(flags),
            backing: Backing::Host { dir: lower },
            hidden: false,
            opts: format!("{lazy}{}", opts.shown()),
        };
        let r = self.mount_row(&mut st, ns, target, spec);
        if r < 0 && st.fuse.get(&dev).is_some_and(|f| f.1 == 0) {
            st.fuse.remove(&dev);
            conn.abort();
        }
        r
    }

    fn anon_dev(st: &mut State) -> (u32, u32) {
        st.next_anon += 1;
        (0, st.next_anon)
    }

    /// Where this instance's tmpfs contents live. Left behind only by a crash, and cleared
    /// by the next instance to find them: a process of that pid is gone or is not ours.
    fn tmpfs_root(&self) -> PathBuf {
        let base = self.guest_dir().join("tmpfs");
        let me = std::process::id();
        if let Ok(dir) = fs::read_dir(&base) {
            for entry in dir.flatten() {
                let pid = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok());
                let alive = pid.is_some_and(|pid| unsafe { libc::kill(pid, 0) } == 0);
                if !alive {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        base.join(me.to_string())
    }

    fn guest_dir(&self) -> PathBuf {
        self.guest_dir.clone()
    }

    fn tmpfs_new(&self, st: &mut State, data: Option<&str>) -> Result<(Backing, (u32, u32)), i32> {
        let dev = Self::anon_dev(st);
        let dir = self.tmpfs_root().join(dev.1.to_string());
        fs::create_dir_all(&dir).map_err(|_| libc::EIO)?;
        let mut meta = [libc::S_IFDIR | 0o1777, 0, 0, 0];
        for option in data.unwrap_or("").split(',') {
            let Some((key, value)) = option.split_once('=') else { continue };
            match key {
                "mode" => {
                    if let Ok(mode) = u32::from_str_radix(value, 8) {
                        meta[0] = libc::S_IFDIR | (mode & 0o7777);
                    }
                }
                "uid" => meta[1] = value.parse().unwrap_or(0),
                "gid" => meta[2] = value.parse().unwrap_or(0),
                _ => {}
            }
        }
        let text = dir.to_string_lossy().into_owned();
        meta_set(&text, meta)?;
        st.tmpfs.insert(dev, (text.clone(), 0));
        Ok((Backing::Host { dir: text }, dev))
    }

    /// What first_stage_init leaves for `selinux_setup`, on top of `image_root`
    /// (`system/core/init/first_stage_init.cpp`): selinuxfs, the /dev directories, /mnt,
    /// /debug_ramdisk and /second_stage_resources with the ramdisk's build.prop in it,
    /// and the ramdisk's kernel modules loaded. The ramdisk itself is gone afterwards, as
    /// after switch_root. Idempotent: an exec or a second guest finds it done.
    pub fn first_stage(self: &Arc<Self>) -> bool {
        if !self.image_root_as(true) {
            return stage_failed("no image root");
        }
        {
            let mut st = self.lock();
            if st.first_stage {
                return true;
            }
            st.first_stage = true;
        }
        let ns = self.lock().root;
        for dir in ["/dev/pts", "/dev/socket", "/dev/dm-user"] {
            if let Err(e) = self.make_dir(ns, dir, 0o755, 0, 0) {
                return stage_failed(&format!("mkdir {dir}: {e}"));
            }
        }
        let r = self.mount_pseudo(ns, Some("devpts".into()), "/dev/pts", "devpts".into(), 0, None);
        if r != 0 {
            return stage_failed(&format!("mount devpts on /dev/pts: {r}"));
        }
        let mounts: [(&str, &str, u64, &str); 4] = [
            ("/sys/fs/selinux", "selinuxfs", 0, ""),
            ("/mnt", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV, "mode=0755,uid=0,gid=1000"),
            ("/debug_ramdisk", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV, "mode=0755,uid=0,gid=0"),
            ("/second_stage_resources", "tmpfs", MS_NOEXEC | MS_NOSUID | MS_NODEV, "mode=0755,uid=0,gid=0"),
        ];
        for (target, fstype, flags, data) in mounts {
            let source = if fstype == "selinuxfs" { "selinuxfs" } else { "tmpfs" };
            let data = (!data.is_empty()).then(|| data.to_owned());
            let r = self.mount_pseudo(ns, Some(source.into()), target, fstype.into(), flags, data);
            if r != 0 {
                return stage_failed(&format!("mount {fstype} on {target}: {r}"));
            }
        }
        for dir in ["/mnt/vendor", "/mnt/product"] {
            if let Err(e) = self.make_dir(ns, dir, 0o755, 0, 0) {
                return stage_failed(&format!("mkdir {dir}: {e}"));
            }
        }
        if let Err(e) = self.first_stage_mounts(ns) {
            return stage_failed(&e);
        }
        let store_ref = self
            .store_dir
            .as_deref()
            .zip(self.store_header.as_deref());
        crate::sysctl::register(&self.vfs, self.layout_facts.as_deref(), store_ref);
        crate::psi::register(&self.vfs);
        // first_stage_init.cpp: a failed copy of the ramdisk's build.prop is FATAL.
        let ramdisk = self.store().map(|s| s.ramdisk()).unwrap_or_default();
        if let Some(prop) = ramdisk.get("/system/etc/ramdisk/build.prop") {
            let Some(bytes) = self.blob(prop) else { return stage_failed("ramdisk build.prop blob") };
            for dir in ["/second_stage_resources/system", "/second_stage_resources/system/etc", "/second_stage_resources/system/etc/ramdisk"] {
                if let Err(e) = self.make_dir(ns, dir, 0o755, 0, 0) {
                    return stage_failed(&format!("mkdir {dir}: {e}"));
                }
            }
            if let Err(e) = self.make_file(ns, "/second_stage_resources/system/etc/ramdisk/build.prop", 0o644, &bytes) {
                return stage_failed(&format!("copy build.prop: {e}"));
            }
        }
        // LoadKernelModules through libmodprobe: modules.load in order, each after the
        // modules modules.dep says it needs, deepest first, each once. A failure there is
        // FATAL without a console, which a guest has no way to see either.
        if let Some(list) = ramdisk.get("/lib/modules/modules.load").and_then(|e| self.blob(e)) {
            let deps = ramdisk.get("/lib/modules/modules.dep").and_then(|e| self.blob(e)).unwrap_or_default();
            let order = crate::modules::boot_order(&String::from_utf8_lossy(&list), &String::from_utf8_lossy(&deps));
            for name in order {
                let path = format!("/lib/modules/{name}");
                let Some(image) = ramdisk.get(&path).and_then(|e| self.blob(e)) else {
                    return stage_failed(&format!("no {path}"));
                };
                if let Err(e) = self.modules.load_boot(&self.vfs, &image) {
                    return stage_failed(&format!("load {path}: {e}"));
                }
            }
        }
        true
    }

    fn blob(&self, entry: &crate::apexstore::Entry) -> Option<Vec<u8>> {
        let store = self.store()?;
        let hash = &entry.target;
        fs::read(store.dir().join("blobs").join(hash.get(..2)?).join(hash)).ok()
    }

    /// The host path behind a guest path on a host-backed mount.
    fn host_of(&self, ns: NsId, path: &str) -> Option<String> {
        let st = self.lock();
        let m = st.table.find(ns, path)?;
        match &m.backing {
            Backing::Host { dir } => {
                Some(format!("{}{}", dir.trim_end_matches('/'), &path[m.target.trim_end_matches('/').len()..]))
            }
            _ => None,
        }
    }

    /// M4-02: the host path behind `path` as the first guest (init) sees it.
    pub fn host_path(&self, path: &str) -> Option<String> {
        let ns = self.lock().root;
        self.host_of(ns, path)
    }

    fn make_dir(&self, ns: NsId, path: &str, mode: u32, uid: u32, gid: u32) -> Result<(), i32> {
        let host = self.host_of(ns, path).ok_or(libc::EROFS)?;
        match fs::create_dir(&host) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(libc::EIO),
        }
        meta_set(&host, [libc::S_IFDIR | mode, uid, gid, 0])
    }

    fn make_file(&self, ns: NsId, path: &str, mode: u32, bytes: &[u8]) -> Result<(), i32> {
        let host = self.host_of(ns, path).ok_or(libc::EROFS)?;
        fs::write(&host, bytes).map_err(|_| libc::EIO)?;
        meta_set(&host, [libc::S_IFREG | mode, 0, 0, 0])
    }

    /// The instance's root becomes the image: what first_stage leaves behind, as far as a
    /// path can see. Anything else first_stage does is M2-09's.
    pub fn image_root(self: &Arc<Self>) -> bool {
        self.image_root_as(false)
    }

    /// `boot`: as first_stage really leaves it (M3-12). `/` is the system partition, a
    /// dm-linear device on `super` like the other logical partitions, and `/data` is not
    /// mounted: that is `mount_all --late`'s. Without it `/` is the whole image and
    /// `/data` is there from the start, as M2-05's guests have it.
    fn image_root_as(self: &Arc<Self>, boot: bool) -> bool {
        let Some(store) = self.store() else { return false };
        if store.entry("/").is_none() {
            return false;
        }
        let mut st = self.lock();
        if st.image {
            return true;
        }
        let ns = st.root;
        let mut seed = MountSpec {
            dev: (0, 1),
            source: "/dev/root".into(),
            fstype: "ext4".into(),
            flags: MS_RDONLY | MS_RELATIME,
            backing: Backing::Tree { key: String::new(), payload: false },
            hidden: false,
            opts: String::new(),
        };
        if boot {
            st.disks = true;
            let fs_layout = self.firststage_layout.clone();
            let made = self.with_dm(&mut st, |dm, host, events| {
                crate::firststage::create_logical(&fs_layout, dm, host, events)
            });
            let minors = match made {
                Ok(minors) => minors,
                Err(e) => return stage_failed(&format!("logical partitions: {e}")),
            };
            if let Some(root_idx) = self.firststage_layout.root_index() {
                if let Some(&system) = minors.get(root_idx) {
                    seed.dev = (DM_MAJOR, system);
                    seed.source = format!("/dev/block/dm-{system}");
                    seed.fstype = self.firststage_layout.logical[root_idx].fstype.into();
                }
            }
            st.logical = minors;
        }
        let change = st.table.reseed(ns, seed);
        self.commit(&mut st, change);
        st.image = true;
        let data = self.guest_dir().join("rw/data");
        if fs::create_dir_all(&data).is_err() {
            return false;
        }
        let data = data.to_string_lossy().into_owned();
        // The tree's own idea of /data: system's, and not everyone's to write.
        let first_run = lget_meta(&data).is_none();
        if first_run && meta_set(&data, [libc::S_IFDIR | 0o771, 1000, 1000, 0]).is_err() {
            return false;
        }
        let rows = [
            ("/proc", "proc", "proc", Backing::Pass { prefix: "/proc".into() }, MS_RELATIME),
            ("/sys", "sysfs", "sysfs", Backing::Pass { prefix: "/sys".into() }, MS_RELATIME),
            ("/data", "/dev/block/vdc", "ext4", Backing::Host { dir: data }, MS_NOSUID | MS_NODEV | MS_NOATIME),
        ];
        let rows = rows.into_iter().filter(|row| !(boot && row.0 == "/data"));
        for (target, source, fstype, backing, flags) in rows {
            let dev = Self::anon_dev(&mut st);
            let spec = MountSpec { dev, source: source.into(), fstype: fstype.into(), flags, backing, hidden: false, opts: String::new() };
            if self.mount_row(&mut st, ns, target, spec) != 0 {
                return false;
            }
        }
        let made = self.tmpfs_new(&mut st, Some("mode=0755"));
        let Ok((backing, dev)) = made else { return false };
        let dev_dir = match &backing {
            Backing::Host { dir } => dir.clone(),
            _ => return false,
        };
        let spec = MountSpec {
            dev,
            source: "tmpfs".into(),
            fstype: "tmpfs".into(),
            flags: MS_NOSUID | MS_RELATIME,
            backing,
            hidden: false,
            opts: String::new(),
        };
        if self.mount_row(&mut st, ns, "/dev", spec) != 0 {
            return false;
        }
        // first_stage_init's mknods. The rest of /dev is ueventd's, from uevents (M3-14).
        for (name, major, minor, mode) in [
            ("null", 1u32, 3u32, 0o666),
            ("random", 1, 8, 0o666),
            ("urandom", 1, 9, 0o666),
            ("kmsg", 1, 11, 0o600),
            ("ptmx", 5, 2, 0o666),
        ] {
            let path = format!("{dev_dir}/{name}");
            if fs::File::create(&path).is_err()
                || meta_set(&path, [libc::S_IFCHR | mode, 0, 0, mkdev(major, minor)]).is_err()
            {
                return false;
            }
        }
        self.fsfake_nodes(&mut st);
        self.trace_nodes(&mut st);
        if boot {
            self.disk_nodes(&mut st);
            let encrypted = self.guest_dir().join("rw/vdc-encrypted").exists();
            self.fsfake.lock().expect("fsfake").vdc_fs = !encrypted;
        }
        crate::bootconfig::register(&self.vfs, self.layout_facts.as_deref());
        self.modules.register(&self.vfs);
        self.vfs.set_image();
        true
    }

    fn mount_bind(self: &Arc<Self>, ns: NsId, source: &str, target: &str, recursive: bool) -> i64 {
        if source.is_empty() || !source.starts_with('/') {
            return err(libc::EPERM);
        }
        let mut st = self.lock();
        let Some(from) = st.table.find(ns, source) else { return err(libc::EINVAL) };
        // With no image a bind of the host's own tree says nothing the guest can read.
        if !st.image && matches!(from.backing, Backing::Pass { .. }) {
            return err(libc::EPERM);
        }
        match st.table.bind(ns, source, target, recursive) {
            Ok(change) => {
                self.commit(&mut st, change);
                0
            }
            Err(errno) => err(errno),
        }
    }

    fn mount(self: &Arc<Self>, call: &Call) -> i64 {
        let [text, size, source, fstype, flags, data] = call.args;
        let flags = flags as u64;
        let mut raw = vec![0u8; (size as usize).min(2 * MAX_PATH + 2)];
        if let Err(errno) = call.read_mem(text as u64, &mut raw) {
            return errno;
        }
        let mut parts = raw.split(|&b| b == 0).map(|p| String::from_utf8_lossy(p).into_owned());
        let target = parts.next().unwrap_or_default();
        let walked = parts.next().unwrap_or_default();
        let read = |addr: i64| guest_str(call, addr as u64);
        let (fstype, source) = match (read(fstype), read(source)) {
            (Ok(fstype), Ok(source)) => (fstype, source),
            (Err(errno), _) | (_, Err(errno)) => return errno,
        };
        if !identity::capable(call, CAP_SYS_ADMIN) {
            return err(libc::EPERM);
        }
        let ns = call.proc().ns();
        if flags & MS_REMOUNT != 0 {
            let mut st = self.lock();
            return match st.table.remount(ns, &target, kept_flags(flags), flags & MS_BIND != 0) {
                Ok(change) => {
                    self.commit(&mut st, change);
                    0
                }
                Err(errno) => err(errno),
            };
        }
        if flags & MS_BIND != 0 {
            return self.mount_bind(ns, &walked, &target, flags & MS_REC != 0);
        }
        let propagation = flags & MS_PROPAGATION;
        if propagation != 0 {
            let kind = match propagation {
                MS_SHARED => Propagation::Shared,
                MS_PRIVATE => Propagation::Private,
                MS_SLAVE => Propagation::Slave,
                MS_UNBINDABLE => Propagation::Unbindable,
                _ => return err(libc::EINVAL),
            };
            let mut st = self.lock();
            return match st.table.set_propagation(ns, &target, kind, flags & MS_REC != 0) {
                Ok(change) => {
                    self.commit(&mut st, change);
                    0
                }
                Err(errno) => err(errno),
            };
        }
        if flags & MS_MOVE != 0 {
            let mut st = self.lock();
            return match st.table.move_mount(ns, &walked, &target) {
                Ok(change) => {
                    self.commit(&mut st, change);
                    0
                }
                Err(errno) => err(errno),
            };
        }
        let data = match data {
            0 => None,
            addr => match read(addr) {
                Ok(data) => data,
                Err(errno) => return errno,
            },
        };
        if fstype.as_deref() == Some("fuse") {
            return self.mount_fuse(call, ns, source, &target, flags, data);
        }
        self.mount_new(ns, source, &walked, &target, fstype, flags, data)
    }

    fn umount(self: &Arc<Self>, call: &Call) -> i64 {
        let flags = call.args[2];
        if flags & !(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW) != 0 {
            return err(libc::EINVAL);
        }
        if !identity::capable(call, CAP_SYS_ADMIN) {
            return err(libc::EPERM);
        }
        let target = match Self::text(call, 0) {
            Ok(target) => target,
            Err(errno) => return errno,
        };
        self.settle();
        let ns = call.proc().ns();
        let mut st = self.lock();
        let Some(row) = st.table.at(ns, &target) else { return err(libc::EINVAL) };
        if row.parent == 0 {
            return err(libc::EINVAL);
        }
        let id = row.id;
        if flags & MNT_DETACH == 0 {
            let busy = st.table.has_children(id)
                || st.dirs.values().any(|dir| dir.mount == id && dir.opened);
            if busy {
                return err(libc::EBUSY);
            }
        }
        match st.table.umount(ns, &target, flags & MNT_DETACH != 0) {
            Ok(change) => {
                self.commit(&mut st, change);
                0
            }
            Err(errno) => err(errno),
        }
    }

    /// A path the shim walked: address and length in args.
    fn text(call: &Call, at: usize) -> Result<String, i64> {
        let mut raw = vec![0u8; (call.args[at + 1] as usize).min(MAX_PATH)];
        call.read_mem(call.args[at] as u64, &mut raw)?;
        String::from_utf8(raw).map_err(|_| err(libc::ENOENT))
    }

    fn dir_entries(store: &Store, tree: &str, entry: &Entry) -> Vec<DirEnt> {
        let mut out = vec![DirEnt::new(".", entry.ino, libc::DT_DIR), DirEnt::new("..", entry.ino, libc::DT_DIR)];
        out.extend(store.children(tree, entry.payload).map(|(name, child)| DirEnt::new(name, child.ino, child.dtype())));
        out
    }

    /// An image directory: `VIEW_DIR`. It has no host file to open, so it is a node of
    /// its own, gone with its one open file.
    fn view_dir(self: &Arc<Self>, call: &Call) -> i64 {
        let (key, guest) = match (Self::text(call, 0), Self::text(call, 2)) {
            (Ok(key), Ok(guest)) => (key, guest),
            (Err(errno), _) | (_, Err(errno)) => return errno,
        };
        let mount = call.args[4] as u32;
        let Some(store) = self.store() else { return err(libc::EIO) };
        let Some(entry) = store.entry(&key) else { return err(libc::ENOENT) };
        let mut st = self.lock();
        let shape = DirShape { mode: entry.st_mode(), uid: entry.uid, gid: entry.gid, ino: entry.ino, size: entry.size };
        self.dir_node(&mut st, call, mount, guest, shape, Self::dir_entries(store, &key, entry))
    }

    /// The root of a devpts mount: `PTS_DIR`. The host lists neither its own /dev/pts to
    /// the App nor only this instance's ptys, so the listing is ours: what `PTS_NOTE` told
    /// of, while the host still has it. devpts numbers the root 1, ptmx 2, pty n n + 3.
    fn pts_dir(self: &Arc<Self>, call: &Call) -> i64 {
        let guest = match Self::text(call, 0) {
            Ok(guest) => guest,
            Err(errno) => return errno,
        };
        let mount = call.args[2] as u32;
        let mut st = self.lock();
        if st.table.get(mount).is_none_or(|m| m.fstype != "devpts") {
            return err(libc::ENOENT);
        }
        let mut entries = vec![
            DirEnt::new(".", 1, libc::DT_DIR),
            DirEnt::new("..", 1, libc::DT_DIR),
            DirEnt::new("ptmx", 2, libc::DT_CHR),
        ];
        for n in st.ptys.live(crate::devpts::host_has) {
            entries.push(DirEnt::new(&n.to_string(), u64::from(n) + 3, libc::DT_CHR));
        }
        let shape = DirShape { mode: libc::S_IFDIR | 0o755, uid: 0, gid: 0, ino: 1, size: 0 };
        self.dir_node(&mut st, call, mount, guest, shape, entries)
    }

    /// `PTS_NOTE`: a guest made pty n through /dev/ptmx.
    fn pts_note(&self, call: &Call) -> i64 {
        let Ok(n) = u32::try_from(call.args[0]) else { return err(libc::EINVAL) };
        self.lock().ptys.note(n);
        0
    }

    /// A directory with no host file: a node of its own for its one open, gone with it.
    fn dir_node(
        self: &Arc<Self>,
        st: &mut State,
        call: &Call,
        mount: u32,
        guest: String,
        shape: DirShape,
        entries: Vec<DirEnt>,
    ) -> i64 {
        let dev = st.table.get(mount).map_or((0, 0), |m| m.dev);
        let ext4 = st.table.get(mount).is_some_and(|m| m.fstype == "ext4");
        st.next_dir += 1;
        let attrs = NodeAttrs {
            path: format!("mnt:{}", st.next_dir),
            link: Some(guest),
            mode: shape.mode,
            rdev: 0,
            uid: shape.uid,
            gid: shape.gid,
            flags: NODE_F_SYNC,
            dev: new_encode_dev(dev.0, dev.1),
            ino: shape.ino,
            size: shape.size,
        };
        let number = Arc::new(OnceLock::new());
        let open = DirNode { storage: self.clone(), entries, node: number.clone(), ext4 };
        match self.vfs.register(&attrs, Arc::new(open)) {
            Ok(node) => {
                let _ = number.set(node);
                st.dirs.insert(node, DirRef { mount, opened: false });
                call.reply_args([i64::from(node), 0, 0]);
                0
            }
            Err(crate::shm::ShmError::TooLong) => err(libc::ENAMETOOLONG),
            Err(_) => err(libc::ENFILE),
        }
    }

    fn view_device(&self, call: &Call) -> i64 {
        match self.vfs.node_by_rdev(call.args[0] as u32) {
            Some(node) => {
                call.reply_args([i64::from(node), 0, 0]);
                0
            }
            None => err(libc::ENXIO),
        }
    }

    /// `/proc/mounts` or `/proc/self/mountinfo` of a namespace.
    /// An open of `/proc/mounts` or a mountinfo (M3-15): what it shows is `ns`, and
    /// fs/proc_namespace.c's `mounts_poll` reports each `ns->event` after its open.
    pub fn watch_mounts(&self, ns: NsId, of: Weak<OpenFile>) {
        let mut watch = self.mount_watch.lock().expect("mount watch");
        watch.retain(|(_, of)| of.strong_count() > 0);
        watch.push((ns, of));
    }

    /// `touch_mnt_namespace`: one byte to every open table of each namespace. A full
    /// socket already holds an event, and one is all a poll reports.
    fn notify_mounts(&self, events: &[NsId]) {
        if events.is_empty() {
            return;
        }
        let watch = self.mount_watch.lock().expect("mount watch");
        for (ns, of) in watch.iter() {
            if events.contains(ns) {
                if let Some(of) = of.upgrade() {
                    of.send(b"!");
                }
            }
        }
    }

    pub fn mounts_text(&self, ns: NsId, info: bool) -> String {
        let st = self.lock();
        if info {
            st.table.render_mountinfo(ns)
        } else {
            st.table.render_mounts(ns)
        }
    }

    /// A path from `/proc/<pid>/maps` as that process's namespace names it.
    /// `guest_of_host` for many paths of one namespace: the visible mounts are taken once,
    /// with the lock held only for that, and each distinct path is answered once (M4-03:
    /// a `/proc/<pid>/maps` has hundreds of lines and a few dozen files).
    pub fn guest_of_host_many(&self, ns: NsId) -> impl FnMut(&str) -> Option<String> + '_ {
        let store = self.store.get().and_then(Option::as_ref);
        let mounts: Vec<(String, Backing)> = {
            let st = self.lock();
            st.table.visible(ns).into_iter().map(|m| (m.target.clone(), m.backing.clone())).collect()
        };
        let mut seen: HashMap<String, Option<String>> = HashMap::new();
        move |host: &str| {
            if let Some(known) = seen.get(host) {
                return known.clone();
            }
            let answer = Self::guest_of_host_in(store, &mounts, host);
            seen.insert(host.to_owned(), answer.clone());
            answer
        }
    }

    fn guest_of_host_in(store: Option<&Store>, mounts: &[(String, Backing)], host: &str) -> Option<String> {
        if let Some(key) = store.and_then(|store| store.path_of_blob(host)) {
            let payload = store.and_then(|s| s.entry(key)).is_some_and(|e| e.payload);
            for (target, backing) in mounts {
                if let Backing::Tree { key: base, payload: p } = backing {
                    if *p == payload && (key.starts_with(base.as_str())) {
                        return Some(format!("{}{}", target.trim_end_matches('/'), &key[base.len()..]));
                    }
                }
            }
            return Some(key.to_owned());
        }
        // M7-07: several mounts can show one host directory (the FUSE view of /data/media,
        // its pass_through bind, /storage's binds of either, /data itself), and a mapping
        // does not say which one its file was opened through. The answer is fixed: the most
        // specific mount (the longest host directory: a bind of Android/data over the FUSE
        // view over /data), then one under /storage (what apps and MediaProvider open by),
        // then the first such (mount order: vold's /storage/emulated before later binds).
        let mut best: Option<(&str, &str, &str)> = None;
        for (target, backing) in mounts {
            let Backing::Host { dir } = backing else { continue };
            let Some(rest) = host.strip_prefix(dir.as_str()) else { continue };
            if !(rest.is_empty() || rest.starts_with('/') || dir.ends_with('/')) {
                continue;
            }
            let rank = |t: &str, d: &str| (d.trim_end_matches('/').len(), t.starts_with("/storage/") || t == "/storage");
            let better = match best {
                None => true,
                Some((t, d, _)) => {
                    let (a, b) = (rank(target, dir), rank(t, d));
                    a.0 > b.0 || (a.0 == b.0 && a.1 && !b.1)
                }
            };
            if better {
                best = Some((target.as_str(), dir.as_str(), rest));
            }
        }
        best.map(|(target, _, rest)| format!("{}{rest}", target.trim_end_matches('/')))
    }

    /// A process joins a namespace, the instance's first one if it has none of its own.
    pub fn ns_enter(&self, ns: Option<NsId>) -> NsId {
        let mut st = self.lock();
        let ns = ns.filter(|&ns| st.table.exists(ns)).unwrap_or(st.root);
        st.table.ns_ref(ns);
        ns
    }

    pub fn ns_slot(&self, ns: NsId) -> u32 {
        self.lock().slots.get(&ns).copied().unwrap_or(0)
    }

    fn ns_drop(self: &Arc<Self>, st: &mut State, ns: NsId) {
        let change = st.table.ns_unref(ns);
        self.commit(st, change);
        if !st.table.exists(ns) {
            if let Some(slot) = st.slots.remove(&ns) {
                st.free_slots.push(slot);
            }
        }
    }

    /// `Instance` holds no `Arc` of this for the call, so it goes through the field.
    pub fn ns_leave(self: &Arc<Self>, ns: NsId) {
        let mut st = self.lock();
        self.ns_drop(&mut st, ns);
    }

    fn ns_unshare(self: &Arc<Self>, call: &Call) -> i64 {
        if !identity::capable(call, CAP_SYS_ADMIN) {
            return err(libc::EPERM);
        }
        let proc = call.proc();
        let old = proc.ns();
        let mut st = self.lock();
        let Some(slot) = st.free_slots.pop() else { return err(libc::ENOMEM) };
        let (ns, change) = match st.table.clone_ns(old) {
            Ok(made) => made,
            Err(errno) => {
                st.free_slots.push(slot);
                return err(errno);
            }
        };
        st.slots.insert(ns, slot);
        self.commit(&mut st, change);
        self.publish(&st, ns);
        proc.set_ns(ns);
        self.ns_drop(&mut st, old);
        i64::from(slot)
    }

    fn ns_open(self: &Arc<Self>, call: &Call) -> i64 {
        let [host, query, ..] = call.args;
        let Some(ns) = call.inst().identity.ns_of(host as u32) else { return err(libc::ENOENT) };
        let mut st = self.lock();
        if !st.table.exists(ns) {
            return err(libc::ENOENT);
        }
        let inode = st.table.inode(ns);
        if query != 0 {
            return inode as i64;
        }
        st.next_dir += 1;
        let attrs = NodeAttrs {
            path: format!("nsfs:{}", st.next_dir),
            link: Some(format!("mnt:[{inode}]")),
            mode: libc::S_IFREG | 0o444,
            rdev: 0,
            uid: 0,
            gid: 0,
            flags: NODE_F_SYNC,
            dev: NSFS_DEV,
            ino: inode,
            size: 0,
        };
        let number = Arc::new(OnceLock::new());
        let open = NsNode { storage: self.clone(), node: number.clone() };
        match self.vfs.register(&attrs, Arc::new(open)) {
            Ok(node) => {
                let _ = number.set(node);
                st.table.ns_ref(ns);
                st.ns_nodes.insert(node, ns);
                call.reply_args([i64::from(node), 0, 0]);
                0
            }
            Err(_) => err(libc::ENFILE),
        }
    }

    fn ns_set(self: &Arc<Self>, call: &Call) -> i64 {
        if !identity::capable(call, CAP_SYS_ADMIN) {
            return err(libc::EPERM);
        }
        let proc = call.proc();
        let mut st = self.lock();
        let Some(&ns) = st.ns_nodes.get(&(call.args[0] as u32)) else { return err(libc::EINVAL) };
        let old = proc.ns();
        if ns != old {
            st.table.ns_ref(ns);
            proc.set_ns(ns);
            self.ns_drop(&mut st, old);
        }
        st.slots.get(&ns).map_or(err(libc::EINVAL), |&slot| i64::from(slot))
    }

    fn ns_node_closed(self: &Arc<Self>, node: u32) {
        let mut st = self.lock();
        if let Some(ns) = st.ns_nodes.remove(&node) {
            self.ns_drop(&mut st, ns);
        }
        drop(st);
        self.vfs.unregister(node);
    }

    fn attr_text(&self, key: &str, attr: &Attr) -> String {
        let st = self.lock();
        let bound = |id: u32| st.loops.bound(id);
        let mut text = match attr {
            Attr::Text(text) => (*text).to_owned(),
            Attr::ZramDisksize => self.fsfake.lock().expect("fsfake").zram.disksize.to_string(),
            Attr::ZramSize => (self.fsfake.lock().expect("fsfake").zram.disksize / 512).to_string(),
            Attr::Tunable(default) => st.tunables.get(key).map_or(*default, String::as_str).to_owned(),
            Attr::Size(blk) => (Self::block_size(&st, *blk) / SECTOR).to_string(),
            Attr::Ro(blk) => u8::from(Self::read_only(&st, *blk)).to_string(),
            Attr::BackingFile(id) => bound(*id).map_or(String::new(), |b| b.backing.file.path.clone()),
            Attr::Offset(id) => bound(*id).map_or(0, |b| b.offset).to_string(),
            Attr::SizeLimit(id) => bound(*id).map_or(0, |b| b.sizelimit).to_string(),
            Attr::LoFlag(id, flag) => {
                u8::from(bound(*id).is_some_and(|b| b.flags & flag != 0)).to_string()
            }
            Attr::DmName(minor) => st.dm.name(*minor).unwrap_or("").to_owned(),
            Attr::DmUuid(minor) => st.dm.uuid(*minor).unwrap_or("").to_owned(),
            Attr::DmSuspended(minor) => u8::from(st.dm.is_suspended(*minor)).to_string(),
        };
        text.push('\n');
        text
    }

    fn track(&self, of: Weak<OpenFile>) {
        self.lock().opens.push(of);
    }
}

/// Requests from `loader/shim/view.c` and its callers.
pub fn syscall(call: &Call) -> i64 {
    let storage = call.inst().storage.clone();
    match call.nr {
        NR_MNT_MOUNT => storage.mount(call),
        NR_MNT_UMOUNT => storage.umount(call),
        NR_VIEW_DIR => storage.view_dir(call),
        NR_VIEW_DEVICE => storage.view_device(call),
        NR_PTS_NOTE => storage.pts_note(call),
        NR_PTS_DIR => storage.pts_dir(call),
        NR_UEVENT_OPEN => storage.uevents.open(call),
        NR_MEDIA_NOTE => match Storage::text(call, 0) {
            Ok(host) => crate::fuse::media().note(&host),
            Err(errno) => errno,
        },
        NR_NS_UNSHARE => storage.ns_unshare(call),
        NR_NS_OPEN => storage.ns_open(call),
        NR_NS_SET => storage.ns_set(call),
        _ => err(libc::ENOSYS),
    }
}

const fn kept_flags(flags: u64) -> u64 {
    let mut keep = flags
        & (MS_RDONLY
            | MS_NOSUID
            | MS_NODEV
            | MS_NOEXEC
            | MS_SYNCHRONOUS
            | MS_MANDLOCK
            | MS_DIRSYNC
            | MS_NOATIME
            | MS_NODIRATIME
            | MS_RELATIME);
    if keep & MS_NOATIME == 0 {
        keep |= MS_RELATIME;
    }
    keep
}

/// Mode, uid, gid and rdev of a host file as the guest sees it: `loader/shim/proto.h`.
/// The instance cannot start; the console says why.
fn stage_failed(what: &str) -> bool {
    eprintln!("appos-kernel: first stage: {what}");
    false
}

pub(crate) fn meta_set(path: &str, meta: [u32; 4]) -> Result<(), i32> {
    let flags = lget_meta(path).map(|v| u32::from_le_bytes(v[16..20].try_into().unwrap())).unwrap_or(0);
    let bytes: Vec<u8> = meta.iter().copied().chain([flags]).flat_map(|v| v.to_le_bytes()).collect();
    let (Ok(path), Ok(name)) = (CString::new(path), CString::new(META_XATTR)) else { return Err(libc::EINVAL) };
    let r = unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), bytes.as_ptr().cast(), bytes.len(), 0) };
    if r < 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
    } else {
        Ok(())
    }
}

fn lget_meta(path: &str) -> Option<[u8; 20]> {
    let (path, name) = (CString::new(path).ok()?, CString::new(META_XATTR).ok()?);
    let mut out = [0u8; 20];
    let n = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), out.as_mut_ptr().cast(), out.len()) };
    (n == 16 || n == 20).then_some(out)
}

/// A namespace file: `/proc/<pid>/ns/mnt` held open, which is what keeps a namespace with
/// no process in it, and what `setns` takes.
struct NsNode {
    storage: Arc<Storage>,
    node: Arc<OnceLock<u32>>,
}

impl Node for NsNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Ok(Arc::new(NsFile { storage: self.storage.clone(), node: self.node.get().copied() }))
    }
}

struct NsFile {
    storage: Arc<Storage>,
    node: Option<u32>,
}

impl File for NsFile {
    fn on_last_close(&self) {
        if let Some(node) = self.node {
            self.storage.ns_node_closed(node);
        }
    }
}

#[derive(Clone, Copy)]
enum ControlKind {
    Loop,
    Dm,
}

struct Control {
    storage: Arc<Storage>,
    kind: ControlKind,
}

impl File for Control {
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        match self.kind {
            ControlKind::Loop => self.storage.loop_control(call, cmd, arg),
            ControlKind::Dm => self.storage.dm_ioctl(call, cmd, arg),
        }
    }
}

struct BlockNode {
    storage: Arc<Storage>,
    blk: Blk,
}

/// One of first_stage's disks: zeros, and writes taken.
struct PlainDisk {
    size: u64,
}

impl File for PlainDisk {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let n = self.size.saturating_sub(pos).min(out.len() as u64) as usize;
        out[..n].fill(0);
        Ok(n)
    }

    fn write(&self, _of: &OpenFile, _call: &Call, pos: u64, data: &[u8]) -> Result<usize, i64> {
        match self.size.saturating_sub(pos).min(data.len() as u64) {
            0 if !data.is_empty() => Err(err(libc::ENOSPC)),
            n => Ok(n as usize),
        }
    }

    fn size(&self) -> u64 {
        self.size
    }

    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        match cmd {
            BLKGETSIZE64 => write_u64(call, arg, self.size),
            BLKGETSIZE => write_u64(call, arg, self.size / SECTOR),
            BLKSSZGET | BLKPBSZGET | BLKBSZGET | BLKIOMIN => write_i32(call, arg, SECTOR as i32),
            BLKIOOPT | BLKALIGNOFF | BLKROGET => write_i32(call, arg, 0),
            _ => err(libc::ENOTTY),
        }
    }
}

impl Node for BlockNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        let mut st = self.storage.lock();
        self.storage.hold(&mut st, self.blk).map_err(err)?;
        drop(st);
        Ok(Arc::new(BlockFile {
            storage: self.storage.clone(),
            blk: self.blk,
            closed: AtomicBool::new(false),
        }))
    }
}

struct BlockFile {
    storage: Arc<Storage>,
    blk: Blk,
    closed: AtomicBool,
}

impl BlockFile {
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let mut st = self.storage.lock();
            self.storage.release(&mut st, self.blk);
        }
    }
}

impl Drop for BlockFile {
    /// An open that never became a file has no last close.
    fn drop(&mut self) {
        self.close();
    }
}

impl File for BlockFile {
    fn attached(&self, of: Weak<OpenFile>) {
        self.storage.track(of);
    }

    fn ioctl(&self, of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        match self.blk {
            Blk::Loop(id) => self.storage.loop_ioctl(id, of, call, cmd, arg),
            Blk::Dm(_) => {
                self.storage.settle();
                self.storage.block_ioctl(self.blk, call, cmd, arg)
            }
        }
    }

    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        self.storage.read_block(self.blk, pos, out)
    }

    fn write(&self, _of: &OpenFile, _call: &Call, pos: u64, data: &[u8]) -> Result<usize, i64> {
        self.storage.write_block(self.blk, pos, data)
    }

    fn size(&self) -> u64 {
        Storage::block_size(&self.storage.lock(), self.blk)
    }

    fn on_last_close(&self) {
        self.close();
    }
}

struct SysFile {
    storage: Arc<Storage>,
    key: String,
    attr: Attr,
}

/// tracefs's `trace_marker`: every write is taken whole, as the kernel's does up to its
/// buffer, and `tracing_mark_write` never moves the offset; there are no trace readers
/// here.
struct TraceMarker;

impl File for TraceMarker {
    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        Ok(data.len())
    }

    fn write_keeps_offset(&self) -> bool {
        true
    }
}

impl File for SysFile {
    fn read(&self, _of: &OpenFile, _call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let text = self.storage.attr_text(&self.key, &self.attr);
        let from = (pos as usize).min(text.len());
        let n = (text.len() - from).min(out.len());
        out[..n].copy_from_slice(&text.as_bytes()[from..from + n]);
        Ok(n)
    }

    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        if matches!(self.attr, Attr::ZramDisksize) {
            let text = std::str::from_utf8(data).map_err(|_| err(libc::EINVAL))?;
            let n = text.trim().parse::<u64>().map_err(|_| err(libc::EINVAL))?;
            let n = n.checked_add(4095).ok_or(err(libc::EINVAL))? & !4095;
            self.storage.fsfake.lock().expect("fsfake").zram.disksize = n;
            if let Some(node) = self.storage.vfs.node_id("/dev/block/zram0") { self.storage.vfs.set_size(node, n); }
            return Ok(data.len());
        }
        if !matches!(self.attr, Attr::Tunable(_)) {
            return Err(err(libc::EIO));
        }
        // apexd's write of read_ahead_kb carries the string's NUL.
        let end = data.iter().position(|&b| b == 0 || b == b'\n').unwrap_or(data.len());
        let text = String::from_utf8_lossy(&data[..end]).into_owned();
        self.storage.lock().tunables.insert(self.key.clone(), text);
        Ok(data.len())
    }

    fn size(&self) -> u64 {
        4096
    }
}

#[derive(Clone)]
pub(crate) struct DirEnt {
    name: String,
    ino: u64,
    dtype: u8,
}

impl DirEnt {
    pub(crate) fn new(name: &str, ino: u64, dtype: u8) -> DirEnt {
        DirEnt { name: name.to_owned(), ino, dtype }
    }
}

/// `struct linux_dirent64`, one to a record, from `*pos`. Stops at what fits.
pub(crate) fn dents(entries: &[DirEnt], pos: &mut u64, size: usize) -> Result<Vec<u8>, i32> {
    let mut out = Vec::new();
    let mut at = *pos as usize;
    while let Some(entry) = entries.get(at) {
        let reclen = (19 + entry.name.len() + 1 + 7) & !7;
        if out.len() + reclen > size {
            if out.is_empty() {
                return Err(libc::EINVAL);
            }
            break;
        }
        let start = out.len();
        out.extend_from_slice(&entry.ino.to_le_bytes());
        out.extend_from_slice(&(at as i64 + 1).to_le_bytes());
        out.extend_from_slice(&(reclen as u16).to_le_bytes());
        out.push(entry.dtype);
        out.extend_from_slice(entry.name.as_bytes());
        out.resize(start + reclen, 0);
        at += 1;
    }
    *pos = at as u64;
    Ok(out)
}

/// One directory of a payload, for one open: `loader/shim/proto.h`, Mounts.
struct DirNode {
    storage: Arc<Storage>,
    entries: Vec<DirEnt>,
    node: Arc<OnceLock<u32>>,
    /// On an ext4 mount: the image's partitions.
    ext4: bool,
}

impl Node for DirNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Ok(Arc::new(DirFile {
            storage: self.storage.clone(),
            entries: self.entries.clone(),
            node: self.node.get().copied(),
            ext4: self.ext4,
        }))
    }
}

struct DirFile {
    storage: Arc<Storage>,
    entries: Vec<DirEnt>,
    /// Set for the one-open nodes of payload directories, which go when it does.
    node: Option<u32>,
    ext4: bool,
}

impl File for DirFile {
    fn attached(&self, of: Weak<OpenFile>) {
        let mut st = self.storage.lock();
        st.opens.push(of);
        if let Some(dir) = self.node.and_then(|node| st.dirs.get_mut(&node)) {
            dir.opened = true;
        }
    }

    fn read(&self, _of: &OpenFile, _call: &Call, _pos: u64, _out: &mut [u8]) -> Result<usize, i64> {
        Err(err(libc::EISDIR))
    }

    fn write(&self, _of: &OpenFile, _call: &Call, _pos: u64, _data: &[u8]) -> Result<usize, i64> {
        Err(err(libc::EBADF))
    }

    /// ext4 has the fscrypt key ioctls whatever the filesystem holds: vold probes for
    /// them with a NULL FS_IOC_ADD_ENCRYPTION_KEY on `/data` while that is still the
    /// system partition's directory, and caches the answer (KeyUtil.cpp). EFAULT says
    /// there; ENOTTY would send it to the session keyring for good. No guest adds a key
    /// to a read-only partition, and none is kept.
    fn ioctl(&self, _of: &OpenFile, call: &Call, cmd: u64, arg: u64) -> i64 {
        const FS_IOC_ADD_ENCRYPTION_KEY: u64 = 0xc050_6617;
        if !self.ext4 || cmd != FS_IOC_ADD_ENCRYPTION_KEY {
            return err(libc::ENOTTY);
        }
        let mut head = [0u8; 80];
        match call.read_mem(arg, &mut head) {
            Ok(()) => err(libc::EOPNOTSUPP),
            Err(_) => err(libc::EFAULT),
        }
    }

    fn getdents(&self, _of: &OpenFile, call: &Call, pos: &mut u64, addr: u64, size: u64) -> i64 {
        let was = *pos;
        let bytes = match dents(&self.entries, pos, size as usize) {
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
        // SEEK_END on a directory lands past every entry.
        self.entries.len() as u64
    }

    fn on_last_close(&self) {
        if let Some(node) = self.node {
            self.storage.lock().dirs.remove(&node);
            self.storage.vfs.unregister(node);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ent(name: &str) -> DirEnt {
        DirEnt::new(name, 7, libc::DT_REG)
    }

    fn aosp34_firststage() -> crate::firststage::FirstStageLayout {
        let facts =
            appos_unpack::facts::LayoutFacts::parse(appos_unpack::facts::GOLDEN_AOSP34_JSON)
                .unwrap();
        crate::firststage::FirstStageLayout::from_facts(&facts)
    }

    #[test]
    fn slave_device_names() {
        let layout = aosp34_firststage();
        assert_eq!(blk_name(&layout, (253, 2)), Some("vda2".into()));
        assert_eq!(blk_name(&layout, (8, 48)), Some("vdc".into()));
        assert_eq!(blk_name(&layout, (253, 49)), Some("vdd1".into()));
        assert_eq!(blk_name(&layout, (DM_MAJOR, 8)), Some("dm-8".into()));
        assert_eq!(blk_name(&layout, (7, 96)), Some("loop12".into()));
        assert_eq!(blk_name(&layout, (999, 999)), None);
    }

    #[test]
    fn sys_block_partitions_are_under_whole_disks() {
        let layout = aosp34_firststage();
        let dirs = sys_block_dirs(&layout);
        for path in [
            "/sys/block/vda",
            "/sys/block/vdb",
            "/sys/block/vdd",
            "/sys/block/vde",
            "/sys/block/vda/vda1",
            "/sys/block/vda/vda2",
            "/sys/block/vdd/vdd1",
            "/sys/block/vde/vde1",
            "/sys/block/vdc",
        ] {
            assert!(dirs.iter().any(|dir| dir == path), "missing {path}");
        }
        assert_eq!(dirs.len(), 9);
        assert!(!dirs.iter().any(|dir| dir == "/sys/block/vda2"));
        assert!(!dirs.iter().any(|dir| dir == "/sys/block/vdc/vdc"));
    }

    #[test]
    fn dirents_are_aligned_and_resume() {
        let list = [ent("."), ent("abcd"), ent("x")];
        let mut pos = 0;
        let bytes = dents(&list, &mut pos, 48).unwrap();
        assert_eq!(pos, 2);
        assert_eq!(bytes.len(), 24 + 24);
        assert_eq!(u16::from_le_bytes([bytes[16], bytes[17]]), 24);
        assert_eq!(i64::from_le_bytes(bytes[8..16].try_into().unwrap()), 1);
        assert_eq!(bytes[18], libc::DT_REG);
        assert_eq!(&bytes[19..21], b".\0");
        assert_eq!(&bytes[24 + 19..24 + 24], b"abcd\0");
        let bytes = dents(&list, &mut pos, 48).unwrap();
        assert_eq!((pos, bytes.len()), (3, 24));
        assert!(dents(&list, &mut pos, 48).unwrap().is_empty());
    }

    #[test]
    fn a_buffer_too_small_for_one_is_an_error() {
        let mut pos = 0;
        assert_eq!(dents(&[ent("abc")], &mut pos, 8), Err(libc::EINVAL));
        assert_eq!(pos, 0);
    }

    #[test]
    fn device_names_and_numbers() {
        assert_eq!(Blk::of((7, 96)), Some(Blk::Loop(12)));
        assert_eq!(Blk::Loop(12).dev(), (7, 96));
        assert_eq!(Blk::of((254, 8)), Some(Blk::Dm(8)));
        assert_eq!(Blk::of((8, 0)), None);
        assert_eq!(parse_dev("7:96"), Some((7, 96)));
        assert_eq!(parse_dev("/dev/x"), None);
        let names = HashMap::from([("apex".to_owned(), 3)]);
        assert_eq!(blk_of_path("/dev/block/loop4", &names), Some(Blk::Loop(4)));
        assert_eq!(blk_of_path("/dev/block/dm-4", &names), Some(Blk::Dm(4)));
        assert_eq!(blk_of_path("/dev/block/mapper/apex", &names), Some(Blk::Dm(3)));
        assert_eq!(blk_of_path("/dev/block/mapper/other", &names), None);
        assert_eq!(blk_of_path("/dev/null", &names), None);
    }

    // M7-07: one host directory behind several mounts, a mapping's path fixed by rank.
    #[test]
    fn maps_path_of_a_shared_host_directory() {
        let host = |d: &str| Backing::Host { dir: d.into() };
        let mounts: Vec<(String, Backing)> = vec![
            ("/data".into(), host("/h/rw/data")),
            ("/mnt/user/0/emulated".into(), host("/h/rw/data/media")),
            ("/mnt/pass_through/0/emulated".into(), host("/h/rw/data/media")),
            ("/storage/emulated".into(), host("/h/rw/data/media")),
            ("/storage/emulated/0/Android/data".into(), host("/h/rw/data/media/0/Android/data")),
            ("/mnt/user/0/emulated/0/Android/data".into(), host("/h/rw/data/media/0/Android/data")),
            ("/storage/x".into(), host("/h/rw/data/media")),
        ];
        let of = |h: &str| Storage::guest_of_host_in(None, &mounts, h);
        assert_eq!(of("/h/rw/data/media/0/DCIM/a.jpg").as_deref(), Some("/storage/emulated/0/DCIM/a.jpg"));
        assert_eq!(of("/h/rw/data/media/0/Android/data/p/f").as_deref(), Some("/storage/emulated/0/Android/data/p/f"));
        assert_eq!(of("/h/rw/data/app/x.apk").as_deref(), Some("/data/app/x.apk"));
        // A name sharing a prefix is not below the directory.
        assert_eq!(of("/h/rw/data/mediax/f").as_deref(), Some("/data/mediax/f"));
        assert_eq!(of("/h/rw/database").as_deref(), None);
        // Without a /storage mount: the first of the most specific.
        let mounts: Vec<(String, Backing)> = mounts.into_iter().filter(|(t, _)| !t.starts_with("/storage")).collect();
        let of = |h: &str| Storage::guest_of_host_in(None, &mounts, h);
        assert_eq!(of("/h/rw/data/media/0/DCIM/a.jpg").as_deref(), Some("/mnt/user/0/emulated/0/DCIM/a.jpg"));
    }
}
