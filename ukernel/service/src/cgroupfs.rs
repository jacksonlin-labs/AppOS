//! cgroupfs (M3-08): `crate::cgtree` as filesystems. `loader/shim/proto.h`, cgroupfs.
//!
//! - A hierarchy is one host directory under the instance's tmpfs root, shown by every
//!   mount of it (one superblock, like the kernel's). Its cgroups are directories and its
//!   control files empty files, each with meta, so a guest's stat, getdents, chmod and
//!   chown need nothing from here: init's `chown system system /dev/cpuset/tasks` sticks.
//! - What the shim asks: `CG_MKDIR` and `CG_RMDIR` keep the tree and the directory in step;
//!   `CG_OPEN` makes a SYNC node for one open of a control file, gone with its last close
//!   (no entry in the node table per file, however many cgroups init and zygote make).
//!   A read from offset 0 renders the file again, as the kernel's seq_file does.
//! - Members are guest ids; `GuestProcs` answers the tree from the instance's process
//!   table and the host's /proc. A registering child joins its parent's cgroups
//!   (`CgroupFs::fork`, from `Instance::add_process`).
//! - `/proc/<pid>/cgroup` and `/proc/cgroups` are `ID_PROC` texts (`crate::procfs`).
//!
//! Lock order: the tree, then the identity tables. Nothing here runs under the vfs lock.

use crate::blockabi::new_encode_dev;
use crate::cgtree::{CgId, Cgroups, Procs};
use crate::channel::Call;
use crate::instance::Instance;
use crate::shm::NodeAttrs;
use crate::vfs::{File, Node, OpenFile, Vfs};
use appos_proto::*;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};

const MAX_PATH: usize = 4096;
/// `cgroup_kf_ops.atomic_write_len`: one write is one page at most.
const ATOMIC_WRITE: usize = 4096;
/// `PF_EXITING`, as `instance::stat_alive` reads it.
const PF_EXITING: u64 = 0x4;

const fn err(errno: i32) -> i64 {
    -(errno as i64)
}

/// One hierarchy's host side.
struct Dir {
    path: String,
    dev: (u32, u32),
}

struct State {
    tree: Cgroups,
    /// By hierarchy index, as `Cgroups` numbers them.
    dirs: Vec<Dir>,
}

pub struct CgroupFs {
    vfs: Arc<Vfs>,
    st: Mutex<State>,
    next_ino: AtomicU64,
}

/// What a mount brings: the host directory, the superblock's device, the filesystem
/// type `/proc/mounts` shows and its options there.
pub struct Mounted {
    pub dir: String,
    pub dev: (u32, u32),
    pub fstype: &'static str,
    pub opts: String,
}

fn host_cpus() -> String {
    fs::read_to_string("/sys/devices/system/cpu/online")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0".into())
}

fn meta(path: &Path, value: [u32; 4]) -> Result<(), i32> {
    crate::storage::meta_set(&path.to_string_lossy(), value)
}

/// A cgroup's control files on the host, owned as `cgroup_kn_set_ugid` leaves them.
fn make_files(dir: &Path, files: &[(String, u32)], uid: u32, gid: u32) -> Result<(), i32> {
    for (name, mode) in files {
        let path = dir.join(name);
        fs::File::create(&path).map_err(|_| libc::EIO)?;
        meta(&path, [libc::S_IFREG | mode, uid, gid, 0])?;
    }
    Ok(())
}

/// `rel` names a cgroup below a hierarchy's root: no empty, `.` or `..` components.
fn clean_rel(rel: &str) -> bool {
    rel.is_empty() || rel.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn split_last(rel: &str) -> (&str, &str) {
    rel.rsplit_once('/').unwrap_or(("", rel))
}

fn read_path(call: &Call, addr: i64, len: i64) -> Result<String, i64> {
    if !(1..=MAX_PATH as i64).contains(&len) {
        return Err(err(libc::ENAMETOOLONG));
    }
    let mut raw = vec![0u8; len as usize];
    call.read_mem(addr as u64, &mut raw)?;
    String::from_utf8(raw).map_err(|_| err(libc::EINVAL))
}

impl CgroupFs {
    pub fn new(vfs: Arc<Vfs>) -> Arc<CgroupFs> {
        Arc::new(CgroupFs {
            vfs,
            st: Mutex::new(State { tree: Cgroups::new(&host_cpus()), dirs: Vec::new() }),
            next_ino: AtomicU64::new(0x60000),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().expect("cgroupfs state")
    }

    /// A mount of `fstype` (`cgroup`, `cgroup2` or `cpuset`). `root` is where the
    /// instance keeps its tmpfs contents; `dev` the device a new superblock gets.
    pub fn mount(&self, fstype: &str, data: Option<&str>, root: &Path, dev: (u32, u32)) -> Result<Mounted, i32> {
        let mut st = self.lock();
        let index = st.tree.mount(fstype, data)?;
        if index == st.dirs.len() {
            let path = root.join(format!("cgroup-{index}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).map_err(|_| libc::EIO)?;
            meta(&path, [libc::S_IFDIR | 0o755, 0, 0, 0])?;
            let h = st.tree.get(index);
            make_files(&path, &h.files(crate::cgtree::ROOT), 0, 0)?;
            st.dirs.push(Dir { path: path.to_string_lossy().into_owned(), dev });
        }
        let h = st.tree.get(index);
        let dir = &st.dirs[index];
        Ok(Mounted {
            dir: dir.path.clone(),
            dev: dir.dev,
            fstype: if h.v2() { "cgroup2" } else { "cgroup" },
            opts: h.super_options(),
        })
    }

    /// The hierarchy and the path below its root of a host path in one of its trees.
    fn locate(st: &State, host: &str) -> Option<(usize, String)> {
        let host = host.trim_end_matches('/');
        for (index, dir) in st.dirs.iter().enumerate() {
            if host == dir.path {
                return Some((index, String::new()));
            }
            if let Some(rest) = host.strip_prefix(dir.path.as_str()).and_then(|r| r.strip_prefix('/')) {
                return clean_rel(rest).then(|| (index, rest.to_owned()));
            }
        }
        None
    }

    fn mkdir(&self, call: &Call) -> i64 {
        let [addr, len, mode, uid, gid, _] = call.args;
        let host = match read_path(call, addr, len) {
            Ok(host) => host,
            Err(errno) => return errno,
        };
        let procs = GuestProcs::of_call(call);
        let mut st = self.lock();
        let Some((index, rel)) = Self::locate(&st, &host) else { return err(libc::ENOENT) };
        if rel.is_empty() {
            return err(libc::EEXIST);
        }
        let (parent, name) = split_last(&rel);
        let h = st.tree.get_mut(index);
        let Some(parent) = h.lookup(parent) else { return err(libc::ENOENT) };
        let cg = match h.mkdir(parent, name) {
            Ok(cg) => cg,
            Err(errno) => return err(errno),
        };
        let (uid, gid) = (uid as u32, gid as u32);
        let files = h.files(cg);
        let path = Path::new(&host);
        let made = fs::create_dir(path)
            .map_err(|_| libc::EIO)
            .and_then(|()| meta(path, [libc::S_IFDIR | (mode as u32 & 0o7777), uid, gid, 0]))
            .and_then(|()| make_files(path, &files, uid, gid));
        if let Err(errno) = made {
            let _ = h.rmdir(cg, &procs);
            let _ = fs::remove_dir_all(path);
            return err(errno);
        }
        0
    }

    fn rmdir(&self, call: &Call) -> i64 {
        let [addr, len, ..] = call.args;
        let host = match read_path(call, addr, len) {
            Ok(host) => host,
            Err(errno) => return errno,
        };
        let procs = GuestProcs::of_call(call);
        let mut st = self.lock();
        let Some((index, rel)) = Self::locate(&st, &host) else { return err(libc::ENOENT) };
        if rel.is_empty() {
            return err(libc::EBUSY);
        }
        let h = st.tree.get_mut(index);
        let Some(cg) = h.lookup(&rel) else {
            let file = fs::symlink_metadata(&host).is_ok_and(|m| !m.is_dir());
            return err(if file { libc::ENOTDIR } else { libc::ENOENT });
        };
        if let Err(errno) = h.rmdir(cg, &procs) {
            return err(errno);
        }
        if fs::remove_dir_all(&host).is_err() {
            eprintln!("appos-kernel: cgroupfs: rmdir {host} left the directory");
        }
        0
    }

    fn open(self: &Arc<Self>, call: &Call) -> i64 {
        let [addr, len, flags, mode, uid, gid] = call.args;
        let host = match read_path(call, addr, len) {
            Ok(host) => host,
            Err(errno) => return errno,
        };
        let (mode, flags) = (mode as u32, flags as i32);
        let st = self.lock();
        let Some((index, rel)) = Self::locate(&st, &host) else { return err(libc::ENOENT) };
        let (dir, name) = split_last(&rel);
        let h = st.tree.get(index);
        let Some(cg) = h.lookup(dir) else { return err(libc::ENOENT) };
        if !h.files(cg).iter().any(|(n, _)| n == name) {
            return err(libc::ENOENT);
        }
        // kernfs_fop_open with KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK: the mode, not caps.
        let access = flags & libc::O_ACCMODE;
        if access != libc::O_RDONLY && mode & 0o222 == 0 {
            return err(libc::EACCES);
        }
        if access != libc::O_WRONLY && mode & 0o444 == 0 {
            return err(libc::EACCES);
        }
        let dev = st.dirs[index].dev;
        drop(st);
        let ino = fs::metadata(&host).map(|m| m.ino()).unwrap_or_else(|_| self.next_ino.fetch_add(1, Ordering::Relaxed));
        let file = Arc::new(CgFile {
            fs: Arc::downgrade(self),
            node: OnceLock::new(),
            index,
            cg,
            dir: dir.to_owned(),
            name: name.to_owned(),
            text: Mutex::new(Vec::new()),
        });
        let attrs = NodeAttrs {
            path: format!("cgroup:{}", self.next_ino.fetch_add(1, Ordering::Relaxed)),
            link: None,
            mode: libc::S_IFREG | (mode & 0o7777),
            rdev: 0,
            uid: uid as u32,
            gid: gid as u32,
            flags: NODE_F_SYNC,
            dev: new_encode_dev(dev.0, dev.1),
            ino,
            size: 0,
        };
        match self.vfs.register(&attrs, Arc::new(CgNode(file.clone()))) {
            Ok(node) => {
                let _ = file.node.set(node);
                call.reply_args([i64::from(node), 0, 0]);
                0
            }
            Err(_) => err(libc::ENFILE),
        }
    }

    /// A process registered as a child of `parent` (host pids).
    pub fn fork(&self, inst: &Instance, parent: u32, child: u32) {
        let mut st = self.lock();
        if st.tree.len() == 0 {
            return;
        }
        let procs = GuestProcs { inst, caller: None };
        let (parent, child) = (procs.h2g(parent), procs.h2g(child));
        st.tree.fork(parent, child, &procs);
    }

    /// `/proc/<host>/cgroup`, or `/proc/<host>/task/<tid>/cgroup` (host ids, tid 0 for
    /// the process). None if `host` is no guest.
    pub fn proc_text(&self, inst: &Instance, host: u32, tid: u32) -> Option<String> {
        inst.identity.resolve(host)?;
        let procs = GuestProcs { inst, caller: None };
        let tgid = procs.h2g(host);
        let tid = if tid == 0 { tgid } else { procs.h2g(tid) };
        Some(self.lock().tree.proc_text(tgid, tid, &procs))
    }

    /// `/proc/cgroups`.
    pub fn cgroups_text(&self) -> String {
        self.lock().tree.cgroups_text()
    }
}

/// One open control file.
struct CgFile {
    fs: Weak<CgroupFs>,
    node: OnceLock<u32>,
    index: usize,
    cg: CgId,
    /// Where the cgroup was at open: a cgroup removed since, or another made in its
    /// place, makes this open stale (ENODEV), as a kernfs node that was removed.
    dir: String,
    name: String,
    /// What the last read from offset 0 rendered.
    text: Mutex<Vec<u8>>,
}

struct CgNode(Arc<CgFile>);

impl Node for CgNode {
    fn open(&self, _flags: u32) -> Result<Arc<dyn File>, i64> {
        Ok(self.0.clone())
    }
}

impl CgFile {
    fn owner(&self) -> Result<Arc<CgroupFs>, i64> {
        self.fs.upgrade().ok_or(err(libc::ENODEV))
    }

    fn live(&self, st: &State) -> bool {
        st.tree.get(self.index).lookup(&self.dir) == Some(self.cg)
    }
}

impl File for CgFile {
    fn read(&self, _of: &OpenFile, call: &Call, pos: u64, out: &mut [u8]) -> Result<usize, i64> {
        let mut text = self.text.lock().expect("cgroup text");
        if pos == 0 {
            let owner = self.owner()?;
            let procs = GuestProcs::of_call(call);
            let st = owner.lock();
            if !self.live(&st) {
                return Err(err(libc::ENODEV));
            }
            *text = st.tree.get(self.index).read(self.cg, &self.name, &procs).map_err(err)?.into_bytes();
        }
        Ok(crate::bootconfig::copy_text(&text, pos, out))
    }

    fn write(&self, _of: &OpenFile, call: &Call, _pos: u64, data: &[u8]) -> Result<usize, i64> {
        if data.len() > ATOMIC_WRITE {
            return Err(err(libc::E2BIG));
        }
        let owner = self.owner()?;
        let procs = GuestProcs::of_call(call);
        let mut st = owner.lock();
        if !self.live(&st) {
            return Err(err(libc::ENODEV));
        }
        st.tree.get_mut(self.index).write(self.cg, &self.name, data, &procs).map_err(err)?;
        Ok(data.len())
    }

    fn on_last_close(&self) {
        if let (Some(owner), Some(&node)) = (self.fs.upgrade(), self.node.get()) {
            owner.vfs.unregister(node);
        }
    }
}

/// The guests as the tree sees them: guest ids, alive or not, from the instance's table
/// and the host's /proc.
pub struct GuestProcs<'a> {
    inst: &'a Instance,
    /// The calling process and thread (host ids) and its credentials.
    caller: Option<(u32, u32, Arc<crate::cred::Cred>)>,
}

/// The fields of `/proc/<pid>/stat` after the command: state is [0], ppid [1], flags
/// [6], starttime [19].
fn stat_fields(path: &str) -> Option<Vec<String>> {
    let stat = fs::read_to_string(path).ok()?;
    let close = stat.rfind(')')?;
    Some(stat[close + 1..].split_whitespace().map(str::to_owned).collect())
}

fn fields_alive(f: &[String]) -> bool {
    let state = f.first().map_or("X", String::as_str);
    let flags = f.get(6).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    state != "Z" && state != "X" && flags & PF_EXITING == 0
}

fn status_tgid(host: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{host}/status")).ok()?;
    status.lines().find_map(|l| l.strip_prefix("Tgid:"))?.trim().parse().ok()
}

impl<'a> GuestProcs<'a> {
    fn of_call(call: &'a Call) -> GuestProcs<'a> {
        let cred = crate::identity::caller(call);
        GuestProcs { inst: call.inst(), caller: Some((call.proc().host_pid, call.host_tid(), cred)) }
    }

    fn init(&self) -> u32 {
        self.inst.identity.init_host()
    }

    fn h2g(&self, host: u32) -> u32 {
        self.inst.identity.h2g(i64::from(host)) as u32
    }

    /// The host id of a guest id. Host pid 1 is never a guest.
    fn g2h(&self, guest: u32) -> Option<u32> {
        let init = self.init();
        match guest {
            0 => None,
            1 => (init != 0).then_some(init),
            g if g == init => None,
            g => Some(g),
        }
    }

    fn is_guest(&self, host: u32) -> bool {
        self.inst.identity.resolve(host).is_some()
    }

    /// A live guest process by host id: its stat fields.
    fn live_process(&self, host: u32) -> Option<Vec<String>> {
        let f = stat_fields(&format!("/proc/{host}/stat"))?;
        (fields_alive(&f) && status_tgid(host) == Some(host) && self.is_guest(host)).then_some(f)
    }
}

impl Procs for GuestProcs<'_> {
    fn caller(&self) -> (u32, u32) {
        match &self.caller {
            Some((pid, tid, _)) => (self.h2g(*pid), self.h2g(*tid)),
            None => (0, 0),
        }
    }

    fn tgid(&self, tid: u32) -> Option<u32> {
        let host = self.g2h(tid)?;
        let f = stat_fields(&format!("/proc/{host}/stat"))?;
        if !fields_alive(&f) {
            return None;
        }
        let tgid = status_tgid(host)?;
        self.live_process(tgid)?;
        Some(self.h2g(tgid))
    }

    fn threads(&self, tgid: u32) -> Vec<u32> {
        let Some(host) = self.g2h(tgid) else { return Vec::new() };
        let Ok(dir) = fs::read_dir(format!("/proc/{host}/task")) else { return Vec::new() };
        let mut out: Vec<u32> = dir
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter(|t| stat_fields(&format!("/proc/{host}/task/{t}/stat")).is_some_and(|f| fields_alive(&f)))
            .map(|t| self.h2g(t))
            .collect();
        out.sort_unstable();
        out
    }

    fn processes(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .inst
            .identity
            .all_hosts()
            .into_iter()
            .filter(|&h| stat_fields(&format!("/proc/{h}/stat")).is_some_and(|f| fields_alive(&f)))
            .map(|h| self.h2g(h))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn token(&self, tgid: u32) -> Option<u64> {
        let f = self.live_process(self.g2h(tgid)?)?;
        f.get(19)?.parse().ok()
    }

    fn parent(&self, tgid: u32) -> Option<u32> {
        let host = self.g2h(tgid)?;
        if host == self.init() {
            return None;
        }
        let f = stat_fields(&format!("/proc/{host}/stat"))?;
        let ppid: u32 = f.get(1)?.parse().ok()?;
        self.is_guest(ppid).then(|| self.h2g(ppid))
    }

    /// `__cgroup1_procs_write`: root, or the target's real or saved uid. v2 goes by the
    /// file's permissions alone, which the shim checked at open.
    fn may_move(&self, tgid: u32, v2: bool) -> Result<(), i32> {
        let Some((_, _, me)) = &self.caller else { return Ok(()) };
        if v2 || me.euid == 0 {
            return Ok(());
        }
        let host = self.g2h(tgid).ok_or(libc::ESRCH)?;
        let target = self.inst.identity.resolve(host).ok_or(libc::ESRCH)?;
        if me.euid == target.uid || me.euid == target.suid {
            Ok(())
        } else {
            Err(libc::EACCES)
        }
    }

    fn kill(&self, tgid: u32) {
        if let Some(host) = self.g2h(tgid) {
            unsafe { libc::kill(host as libc::pid_t, libc::SIGKILL) };
        }
    }
}

pub fn syscall(call: &Call) -> i64 {
    let cg = call.inst().storage.cgroups.clone();
    match call.nr {
        NR_CG_MKDIR => cg.mkdir(call),
        NR_CG_RMDIR => cg.rmdir(call),
        NR_CG_OPEN => cg.open(call),
        _ => err(libc::ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rel_paths_never_climb() {
        assert!(clean_rel(""));
        assert!(clean_rel("uid_0/pid_1"));
        assert!(!clean_rel("../x"));
        assert!(!clean_rel("a//b"));
        assert!(!clean_rel("a/./b"));
        assert_eq!(split_last("a/b/tasks"), ("a/b", "tasks"));
        assert_eq!(split_last("tasks"), ("", "tasks"));
    }

    #[test]
    fn stat_fields_follow_the_command() {
        let dir = std::env::temp_dir().join(format!("appos-cg-stat-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("stat");
        let mut line = String::from("42 (a (b) c) S 7 42 42 0 -1 4194560");
        for i in 0..12 {
            line.push_str(&format!(" {i}"));
        }
        line.push_str(" 12345 0\n");
        fs::write(&path, line).unwrap();
        let f = stat_fields(&path.to_string_lossy()).unwrap();
        assert_eq!((f[0].as_str(), f[1].as_str(), f[19].as_str()), ("S", "7", "12345"));
        assert!(fields_alive(&f));
        let _ = fs::remove_dir_all(&dir);
    }
}
